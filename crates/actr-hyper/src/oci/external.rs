//! Narrow OCI transport for an independently supervised Guest.
//!
//! The trusted host authenticates the socket peer, grants and caller. There
//! is no HostRequest service on this transport. A failed or cancelled exchange
//! consumes the socket, so a late reply cannot serve a different invocation.
use actr_protocol::{
    ActrError, ActrId, ActrResult, RpcEnvelope,
    oci::{self, Body, Frame, Invocation, InvocationKind},
};
use std::time::Duration;
use tokio::{net::UnixStream, time::timeout};
use uuid::Uuid;

pub struct ExternalGuest {
    connection: Option<UnixStream>,
    token: Vec<u8>,
    sequence: u64,
}

fn invalid() -> ActrError {
    ActrError::DecodeFailure("invalid external OCI exchange".into())
}

impl ExternalGuest {
    /// Use the registered identity and the capabilities of the verified manifest.
    pub async fn start(
        stream: UnixStream,
        id: ActrId,
        capabilities: Vec<String>,
    ) -> ActrResult<Self> {
        let mut guest = Self {
            connection: Some(stream),
            token: Uuid::new_v4().as_bytes().to_vec(),
            sequence: 0,
        };
        let hello = oci::Hello {
            major: oci::MAJOR,
            minor: oci::MINOR,
            actr: Some(id.clone()),
            capabilities: capabilities.clone(),
        };
        let response = guest.exchange(Body::Hello(hello)).await?;
        if !matches!(response,Body::HelloAck(ack) if ack.major==oci::MAJOR && ack.minor==oci::MINOR && ack.capabilities==capabilities)
        {
            return Err(invalid());
        }
        for kind in [InvocationKind::Start, InvocationKind::Ready] {
            if !guest.invoke(kind, None, id.clone()).await?.is_empty() {
                return Err(invalid());
            }
        }
        Ok(guest)
    }
    /// Forward a peer call only after Hyper has authenticated the caller
    /// and applied the Service ACL. Derive the caller from the request context.
    pub async fn dispatch(&mut self, envelope: RpcEnvelope, caller: ActrId) -> ActrResult<Vec<u8>> {
        self.invoke(InvocationKind::Dispatch, Some(envelope), caller)
            .await
    }
    async fn invoke(
        &mut self,
        kind: InvocationKind,
        envelope: Option<RpcEnvelope>,
        caller: ActrId,
    ) -> ActrResult<Vec<u8>> {
        let request_id = envelope
            .as_ref()
            .map_or_else(|| self.sequence.to_string(), |e| e.request_id.clone());
        let frame = Body::Invoke(Invocation {
            kind: kind as i32,
            caller: Some(caller),
            envelope,
            token: Uuid::new_v4().as_bytes().to_vec(),
            request_id: request_id.clone(),
            expects_response: true,
            observation: None,
        });
        match self.exchange(frame).await {
            Ok(Body::InvokeResult(reply)) if reply.outcome.is_some() => reply.into_actr_result(),
            _ => {
                self.connection = None;
                if kind == InvocationKind::Dispatch {
                    Err(ActrError::DeliveryUncertain {
                        operation_id: request_id,
                        cause: "external OCI Guest did not confirm delivery".into(),
                    })
                } else {
                    Err(invalid())
                }
            }
        }
    }
    async fn exchange(&mut self, body: Body) -> ActrResult<Body> {
        let mut stream = self
            .connection
            .take()
            .ok_or_else(|| ActrError::Unavailable("external OCI Guest is closed".into()))?;
        let request = Frame {
            session: self.token.clone(),
            sequence: self.sequence,
            body: Some(body),
        };
        let reply = timeout(Duration::from_secs(30), async {
            oci::write_frame(&mut stream, &request).await?;
            oci::read_frame(&mut stream).await
        })
        .await
        .map_err(|_| ActrError::TimedOut)?
        .map_err(|_| invalid())?;
        if reply.session != request.session || reply.sequence != request.sequence {
            return Err(invalid());
        }
        let result = reply.body.ok_or_else(invalid)?;
        self.sequence = self.sequence.checked_add(1).ok_or_else(invalid)?;
        self.connection = Some(stream);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn wrong_sequence_irrevocably_closes_a_session() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let mut guest = ExternalGuest {
            connection: Some(client),
            token: vec![4; 16],
            sequence: 6,
        };
        let task = tokio::spawn(async move {
            let mut call = oci::read_frame(&mut server).await.unwrap();
            call.sequence += 1;
            oci::write_frame(&mut server, &call).await.unwrap()
        });
        assert!(guest.exchange(Body::Shutdown(oci::Empty {})).await.is_err());
        assert!(guest.connection.is_none());
        task.await.unwrap();
    }
    #[tokio::test]
    async fn rejects_changed_capabilities_before_start() {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let worker = tokio::spawn(async move {
            let mut call = oci::read_frame(&mut peer).await.unwrap();
            call.body = Some(Body::HelloAck(oci::HelloAck {
                major: oci::MAJOR,
                minor: oci::MINOR,
                capabilities: vec!["other".into()],
            }));
            oci::write_frame(&mut peer, &call).await.unwrap();
        });
        assert!(
            ExternalGuest::start(
                stream,
                ActrId::from_string_repr("2.service@example.test").unwrap(),
                vec!["actr.receive".into()]
            )
            .await
            .is_err()
        );
        worker.await.unwrap();
    }
}
