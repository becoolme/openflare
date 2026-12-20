//! Raw redis connection for the kvrocks suites.

/// Connects without the client library's 500 ms reply cap, matching the
/// provider's own connections: the suites assert behavior, not latency.
pub async fn connect(client: &redis::Client) -> redis::aio::MultiplexedConnection {
    let config = redis::AsyncConnectionConfig::new()
        .set_connection_timeout(None)
        .set_response_timeout(None);
    client
        .get_multiplexed_async_connection_with_config(&config)
        .await
        .unwrap()
}
