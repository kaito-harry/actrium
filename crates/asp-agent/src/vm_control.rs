//! A VM manager receives only typed operations. The workload paths and
//! executable selection belong to the operating system's service policy.
use anyhow::{Context, Result, ensure};
use asp_protocol::Task;
use serde::{Deserialize, Serialize};
use std::{future::Future, pin::Pin, time::Duration};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum VmRequest {
    List,
    Status {
        service: Uuid,
    },
    Start {
        service: Uuid,
        operation_id: Uuid,
        revision: u64,
    },
    Stop {
        service: Uuid,
    },
    ReadReady {
        service: Uuid,
        operation_id: Uuid,
        revision: u64,
    },
    Clean {
        service: Uuid,
    },
}

impl VmRequest {
    pub(crate) fn for_task(action: &str, task: &Task) -> Result<Self> {
        let service = task.service_id;
        let operation_id = task.operation_id;
        let revision = task.revision;
        ensure!(
            !service.is_nil() && !operation_id.is_nil() && revision > 0,
            "invalid operation"
        );
        Ok(match action {
            "start" => Self::Start {
                service,
                operation_id,
                revision,
            },
            "read-ready" => Self::ReadReady {
                service,
                operation_id,
                revision,
            },
            "stop" => Self::Stop { service },
            "clean" => Self::Clean { service },
            _ => anyhow::bail!("unsupported VM action"),
        })
    }
}

/// One implementation per Agent. Return an empty acknowledgement, the
/// canonical ready Actr ID or the systemd properties expected by the VM observer.
pub trait VmControl: Send + Sync {
    /// A live storage ceiling. Zero keeps enrollment and control available,
    /// but this worker must not accept new package placements.
    fn storage_bytes(&self) -> Option<u64> {
        None
    }

    fn invoke(
        &self,
        request: VmRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>>;
}

pub(super) async fn invoke(
    control: &dyn VmControl,
    request: VmRequest,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let output = tokio::time::timeout(timeout, control.invoke(request))
        .await
        .context("VM provider timed out")??;
    ensure!(output.len() <= 8192, "oversized VM provider response");
    if matches!(
        request,
        VmRequest::Start { .. } | VmRequest::Stop { .. } | VmRequest::Clean { .. }
    ) {
        ensure!(output.is_empty(), "unexpected VM acknowledgement data");
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;
    struct Probe(Vec<u8>);
    impl VmControl for Probe {
        fn invoke(
            &self,
            _: VmRequest,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
            Box::pin(ready(Ok(self.0.clone())))
        }
    }
    #[tokio::test]
    async fn typed_control_rejects_overflow_and_unexpected_data() {
        let timeout = Duration::from_secs(1);
        let service = Uuid::new_v4();
        assert!(
            invoke(
                &Probe(vec![1; 8193]),
                VmRequest::Status { service },
                timeout
            )
            .await
            .is_err()
        );
        assert!(
            invoke(&Probe(vec![1]), VmRequest::Clean { service }, timeout)
                .await
                .is_err()
        );
        invoke(&Probe(vec![]), VmRequest::Stop { service }, timeout)
            .await
            .unwrap();
        let valid = VmRequest::ReadReady {
            service,
            operation_id: Uuid::new_v4(),
            revision: 4,
        };
        let mut serialized = serde_json::to_value(valid).unwrap();
        assert_eq!(serialized["action"], "read-ready");
        assert_eq!(
            serde_json::from_value::<VmRequest>(serialized.clone()).unwrap(),
            valid
        );
        serialized["path"] = serde_json::json!("unexpected");
        assert!(serde_json::from_value::<VmRequest>(serialized).is_err());
    }
}
