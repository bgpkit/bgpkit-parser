//! Consume the RouteViews AMSIX AS34968 topic from the Kafka brokers and archive the received BGP
//! messages into an MRT file.
//!
//! The RouteViews brokers run Kafka 4.x, which dropped the old client protocol API versions
//! ([KIP-896]). The `kafka` crate is unmaintained and still sends `ListOffsets` v0 and `Fetch` v0,
//! so the broker closes the connection instead of replying. `rskafka` negotiates API versions with
//! an `ApiVersions` request first and consumes with `Fetch` v4, which Kafka 4.x still accepts.
//!
//! `rskafka` has no consumer groups, so this example does not commit offsets: every run starts at
//! the earliest record still retained by the topic. The partitions are polled in turn because the
//! single output file is written from one place.
//!
//! [KIP-896]: https://cwiki.apache.org/confluence/display/KAFKA/KIP-896%3A+Remove+old+client+protocol+API+versions+in+Kafka+4.0

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bgpkit_parser::models::MrtRecord;
use bgpkit_parser::{parse_bmp_msg, parse_openbmp_header};
use bytes::Bytes;
use log::{error, info};
use rskafka::client::error::{Error as ClientError, ProtocolError};
use rskafka::client::partition::{OffsetAt, PartitionClient, UnknownTopicHandling};
use rskafka::client::ClientBuilder;
use rskafka::record::Record;

const BROKER: &str = "stream.routeviews.org:9092";
const TOPIC: &str = "routeviews.amsix.34968.bmp_raw";
const MRT_OUTPUT_FILE: &str = "bgpkit_routeviews_archive_example.mrt.bz2";
/// Upper bound of a single fetch, and how long the broker may hold an empty fetch open.
const MAX_FETCH_BYTES: i32 = 10_000_000;
const FETCH_MAX_WAIT_MS: i32 = 500;

/// Set by the Ctrl+C handler; the archiving loop checks it between batches.
static STOP: AtomicBool = AtomicBool::new(false);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    ctrlc::set_handler(|| {
        info!("received Ctrl+C, finishing the current batch");
        STOP.store(true, Ordering::Relaxed);
    })?;
    let archived = AtomicUsize::new(0);

    let client = ClientBuilder::new(vec![BROKER.to_owned()])
        .client_id("bgpkit-parser-example")
        .build()
        .await?;

    // One cursor per partition, each starting at the earliest record the topic still retains.
    let mut partitions: Vec<(PartitionClient, i64)> = Vec::new();
    for topic in client.list_topics().await? {
        if topic.name != TOPIC {
            continue;
        }
        for partition in topic.partitions.iter().copied() {
            let partition_client = client
                .partition_client(&topic.name, partition, UnknownTopicHandling::Retry)
                .await?;
            let next_offset = partition_client.get_offset(OffsetAt::Earliest).await?;
            partitions.push((partition_client, next_offset));
        }
    }
    if partitions.is_empty() {
        anyhow::bail!("topic {TOPIC} not found on {BROKER}");
    }
    info!(
        "archiving {} partition(s) of {TOPIC} to {MRT_OUTPUT_FILE}",
        partitions.len()
    );

    // The bz2 encoder is used directly instead of `oneio::get_writer`: oneio's writer wraps
    // reqwest's blocking client, whose runtime cannot be dropped once it is inside an async task.
    let file = std::fs::File::create(MRT_OUTPUT_FILE)?;
    let mut writer = bzip2::write::BzEncoder::new(file, bzip2::Compression::best());
    'archiving: loop {
        for (partition_client, next_offset) in partitions.iter_mut() {
            if STOP.load(Ordering::Relaxed) {
                break 'archiving;
            }
            let records = match partition_client
                .fetch_records(*next_offset, 1..MAX_FETCH_BYTES, FETCH_MAX_WAIT_MS)
                .await
            {
                Ok((records, _high_watermark)) => records,
                Err(err) if is_offset_out_of_range(&err) => {
                    // The topic's retention policy pruned the offset we were waiting on. Rewind to
                    // the earliest record that still exists instead of failing the partition.
                    *next_offset = partition_client.get_offset(OffsetAt::Earliest).await?;
                    continue;
                }
                Err(err) => return Err(err.into()),
            };

            for fetched in records {
                *next_offset = fetched.offset + 1;
                let Some(mrt_bytes) = encode_mrt_record(fetched.record) else {
                    continue;
                };
                writer.write_all(&mrt_bytes)?;
                let count = archived.fetch_add(1, Ordering::Relaxed) + 1;
                if count.is_multiple_of(1000) {
                    info!("archived {count} records");
                }
            }
            writer.flush()?;
        }
    }

    // Finish the bz2 stream so the archive stays readable after the interrupt.
    writer.finish()?;
    info!(
        "archived {} BGP messages to {MRT_OUTPUT_FILE}",
        archived.load(Ordering::Relaxed)
    );
    Ok(())
}

fn is_offset_out_of_range(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::ServerError {
            protocol_error: ProtocolError::OffsetOutOfRange,
            ..
        }
    )
}

/// Parse one OpenBMP message and re-encode it as an MRT record.
fn encode_mrt_record(record: Record) -> Option<Bytes> {
    let mut bytes = Bytes::from(record.value?);

    let _header = match parse_openbmp_header(&mut bytes) {
        Ok(header) => header,
        Err(err) => {
            error!("failed to parse OpenBMP header: {err}");
            return None;
        }
    };

    let msg = match parse_bmp_msg(&mut bytes) {
        Ok(msg) => msg,
        Err(err) => {
            error!(
                "cannot parse BMP: {err}; remaining bytes: {}",
                hex::encode(&bytes)
            );
            return None;
        }
    };

    let mrt_record = match MrtRecord::try_from(&msg) {
        Ok(record) => record,
        Err(msg) => {
            error!("cannot convert BMP message to an MRT record: {msg:?}");
            return None;
        }
    };

    match mrt_record.encode() {
        Ok(bytes) => Some(bytes),
        Err(err) => {
            error!("cannot encode MRT record: {err}");
            None
        }
    }
}
