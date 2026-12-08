//! Consume OpenBMP messages from the RouteViews Kafka brokers and print the parsed BGP elements.
//!
//! The RouteViews brokers run Kafka 4.x, which dropped the old client protocol API versions
//! ([KIP-896]). The `kafka` crate is unmaintained and still sends `ListOffsets` v0 and `Fetch` v0,
//! so the broker closes the connection instead of replying. `rskafka` negotiates API versions with
//! an `ApiVersions` request first and consumes with `Fetch` v4, which Kafka 4.x still accepts.
//!
//! `rskafka` has no consumer groups: this example starts every partition at its latest offset and
//! does not commit offsets, so restarting it continues from the then-current end of the stream.
//!
//! [KIP-896]: https://cwiki.apache.org/confluence/display/KAFKA/KIP-896%3A+Remove+old+client+protocol+API+versions+in+Kafka+4.0

use std::sync::Arc;

use bgpkit_parser::parser::bmp::messages::BmpMessageBody;
use bgpkit_parser::{parse_bmp_msg, parse_openbmp_header, Elementor};
use bytes::Bytes;
use log::{error, info, warn};
use rskafka::client::error::{Error as ClientError, ProtocolError};
use rskafka::client::partition::{OffsetAt, UnknownTopicHandling};
use rskafka::client::Client;
use rskafka::record::Record;

const BROKER: &str = "stream.routeviews.org:9092";
/// Every peer of the RouteViews AMS-IX collector; narrow this pattern to follow fewer topics.
const TOPIC_PATTERN: &str = r"routeviews\.amsix\.ams\..*\.bmp_raw";
/// Upper bound of a single fetch, and how long the broker may hold an empty fetch open.
const MAX_FETCH_BYTES: i32 = 10_000_000;
const FETCH_MAX_WAIT_MS: i32 = 1_000;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let client = Arc::new(
        rskafka::client::ClientBuilder::new(vec![BROKER.to_owned()])
            .client_id("bgpkit-parser-example")
            .build()
            .await?,
    );

    let topic_pattern = regex::Regex::new(TOPIC_PATTERN)?;
    let mut tasks = Vec::new();

    for topic in client.list_topics().await? {
        if !topic_pattern.is_match(&topic.name) {
            continue;
        }
        info!(
            "following topic {} ({} partition(s))",
            topic.name,
            topic.partitions.len()
        );
        for partition in topic.partitions.iter().copied() {
            let client = Arc::clone(&client);
            let topic_name = topic.name.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(err) = consume_partition(&client, &topic_name, partition).await {
                    error!("topic {topic_name} partition {partition} stopped: {err:#}");
                }
            }));
        }
    }

    if tasks.is_empty() {
        anyhow::bail!("no topic matched {TOPIC_PATTERN} on {BROKER}");
    }
    info!("reading from {} partition(s)", tasks.len());

    for task in tasks {
        task.await?;
    }
    Ok(())
}

/// Follow one partition and print every parsed element it carries.
async fn consume_partition(client: &Client, topic: &str, partition: i32) -> anyhow::Result<()> {
    let partition_client = client
        .partition_client(topic, partition, UnknownTopicHandling::Retry)
        .await?;

    // Start at the offset the next produced record will take: this example only follows live
    // messages, it does not replay the topic.
    let mut next_offset = partition_client.get_offset(OffsetAt::Latest).await?;

    loop {
        let (records, _high_watermark) = match partition_client
            .fetch_records(next_offset, 1..MAX_FETCH_BYTES, FETCH_MAX_WAIT_MS)
            .await
        {
            Ok(fetched) => fetched,
            Err(err) if is_offset_out_of_range(&err) => {
                // The topic's retention policy pruned the offset we were waiting on. Rewind to the
                // earliest record that still exists instead of failing the partition.
                warn!(
                    "offset {next_offset} of {topic}/{partition} was pruned, \
                     restarting from the earliest retained record"
                );
                next_offset = partition_client.get_offset(OffsetAt::Earliest).await?;
                continue;
            }
            Err(err) => return Err(err.into()),
        };

        for fetched in records {
            next_offset = fetched.offset + 1;
            print_record(fetched.record);
        }
    }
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

fn print_record(record: Record) {
    let Some(value) = record.value else {
        return;
    };
    let mut bytes = Bytes::from(value);

    let header = match parse_openbmp_header(&mut bytes) {
        Ok(header) => header,
        Err(err) => {
            error!("failed to parse OpenBMP header: {err}");
            return;
        }
    };

    let msg = match parse_bmp_msg(&mut bytes) {
        Ok(msg) => msg,
        Err(err) => {
            error!(
                "failed to parse BMP message: {err}; remaining bytes: {}",
                hex::encode(&bytes)
            );
            return;
        }
    };

    let Some(per_peer_header) = msg.per_peer_header else {
        return;
    };
    let BmpMessageBody::RouteMonitoring(monitoring) = msg.message_body else {
        return;
    };

    // Use the BMP per-peer timestamp (BGP event time) instead of the OpenBMP header timestamp
    // (collection time). Fall back to the OpenBMP timestamp only when the per-peer timestamp is
    // unavailable, as fixed for issue #279.
    let timestamp = if per_peer_header.timestamp > 0.0 {
        per_peer_header.timestamp
    } else {
        header.timestamp
    };

    for elem in Elementor::bgp_to_elems(
        monitoring.bgp_message,
        timestamp,
        &per_peer_header.peer_ip,
        &per_peer_header.peer_asn,
    ) {
        info!("{elem}");
    }
}
