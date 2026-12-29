//! Resolve an OSS object only inside the VM operation that claimed it.
//! The scope uses the active, pinned Agent mTLS client. Neither the client
//! identity nor the signed URL is added to a serialized task.
use crate::{AgentSession, Config, Report, Task};
use actr_protocol::verifier::now_ms;
use anyhow::{Result, anyhow, ensure};
use asp_protocol::{
    Action,
    authorization::{
        DirectDeploymentApproval, DirectDeploymentQuery, MAX_DELIVERY_BYTES, PackageDelivery,
    },
};
use std::cell::Cell;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageSource {
    Cached,
    OssBeijingInternal,
}

struct Delivery {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    approval: DirectDeploymentApproval,
    operation: Uuid,
    revision: u64,
    granted: Cell<bool>,
    source: Cell<Option<PackageSource>>,
}

tokio::task_local! {
    static CURRENT: Delivery;
}

pub(super) async fn execute(
    config: &Config,
    session: &AgentSession,
    task: &Task,
    approval: Option<DirectDeploymentApproval>,
) -> Result<Report> {
    let work = crate::execute(config, task);
    let Some(approval) =
        approval.filter(|_| matches!(task.action, Action::Start | Action::Restart))
    else {
        return work.await;
    };
    let delivery = Delivery {
        client: session.client.clone(),
        endpoint: config
            .asp_url
            .join(&format!("v1/agent/{}/package-delivery", session.pool_id))?,
        approval,
        operation: task.operation_id,
        revision: task.revision,
        granted: Cell::new(false),
        source: Cell::new(None),
    };
    CURRENT.scope(delivery, work).await
}

fn unavailable() -> anyhow::Error {
    anyhow!("package delivery unavailable for this VM operation")
}

/// Request the approved object's short-lived URL from the active VM start
/// future. Call this only after an authenticated Broker cache miss.
pub async fn request_package_delivery(query: DirectDeploymentQuery) -> Result<PackageDelivery> {
    query.check().map_err(anyhow::Error::msg)?;
    let request = CURRENT
        .try_with(|current| {
            ensure!(
                query.operation_id == current.operation
                    && query.revision == current.revision
                    && query.service_id == current.approval.boot.service_id
                    && current.source.get().is_none()
                    && !current.granted.get(),
                "unrelated or duplicate package request"
            );
            Ok::<_, anyhow::Error>(current.client.post(current.endpoint.clone()).json(&query))
        })
        .map_err(|_| unavailable())??;
    let mut response = request.send().await.map_err(|_| unavailable())?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "package grant denied"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        ensure!(
            chunk.len() <= MAX_DELIVERY_BYTES - body.len(),
            "oversized package grant"
        );
        body.extend_from_slice(&chunk);
    }
    let reply: PackageDelivery = serde_json::from_slice(&body).map_err(|_| unavailable())?;
    CURRENT
        .try_with(|current| {
            ensure!(
                reply.matches_request(&query, &current.approval, now_ms())
                    && current.source.get().is_none()
                    && !current.granted.replace(true),
                "unrelated or expired package grant"
            );
            Ok(reply)
        })
        .map_err(|_| unavailable())?
}

/// Record the acquisition only after Broker acknowledgement. The Agent
/// includes these bounded facts in the existing operation report on success.
pub fn record_package_source(source: PackageSource) -> Result<()> {
    CURRENT
        .try_with(|current| {
            ensure!(
                current.granted.get() == (source == PackageSource::OssBeijingInternal)
                    && current.source.get().is_none(),
                "inconsistent package source"
            );
            current.source.set(Some(source));
            Ok(())
        })
        .map_err(|_| unavailable())?
}

pub(super) fn success_detail(action: Action) -> String {
    let mut message = format!("{action:?} completed");
    let _ = CURRENT.try_with(|current| {
        let source = match current.source.get() {
            Some(PackageSource::Cached) => "spool",
            Some(PackageSource::OssBeijingInternal) => "oss-cn-beijing-internal",
            None => return,
        };
        let release = &current.approval.release;
        message.push_str(&format!(
            " package_source={source} bytes={} sha256={}",
            release.size, release.package.service.sha256
        ));
    });
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn grants_and_source_reports_require_the_claimed_start_future() {
        let query = DirectDeploymentQuery {
            service_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            revision: 1,
            nonce: [1; 32],
        };
        assert!(request_package_delivery(query).await.is_err());
        assert!(record_package_source(PackageSource::Cached).is_err());
        assert_eq!(success_detail(Action::Start), "Start completed");
    }
}
