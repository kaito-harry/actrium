//! Narrow OCI transport for an independently supervised Guest.
//!
//! The trusted host authenticates the socket peer, grants and caller. There
//! is no HostRequest service on this transport. A failed or cancelled exchange
//! consumes the socket, so a late reply cannot serve a different invocation.
use super::session::{SessionGate, denied};
use actr_protocol::{
    ActrError, ActrId, ActrResult, RpcEnvelope,
    oci::{self, Body, Frame, Invocation, InvocationKind},
};
use std::{sync::Arc, time::Duration};
use tokio::{net::UnixStream, time::timeout};
use uuid::Uuid;

pub struct ExternalGuest {
    service: ActrId,
    gate: Arc<SessionGate>,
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
        gate: Arc<SessionGate>,
    ) -> ActrResult<Self> {
        let mut guest = Self {
            gate,
            service: id.clone(),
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
    pub async fn dispatch_authenticated(
        &mut self,
        envelope: RpcEnvelope,
        ctx: &impl actr_framework::Context,
    ) -> ActrResult<Vec<u8>> {
        let caller = ctx.caller_id().ok_or_else(denied)?;
        if ctx.self_id() != &self.service
            || ctx.request_id() != envelope.request_id
            || caller.realm != self.service.realm
            || caller == &self.service
            || ActrId::from_string_repr(&caller.to_string_repr())
                .as_ref()
                .ok()
                != Some(caller)
        {
            return Err(denied());
        }
        let header = self.gate.begin(&envelope, caller)?;
        let reply = self
            .invoke(InvocationKind::Dispatch, Some(envelope), caller.clone())
            .await?;
        self.gate.finish(&header, caller, &reply)?;
        Ok(reply)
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
    async fn guest_starts_without_a_peer_and_only_dispatches_live_authenticated_calls() {
        use actr_framework::test_support::DummyContext;
        use actr_protocol::{Direction, verifier::now_ms};
        let service = ActrId::from_string_repr("2.service@example.test").unwrap();
        let peer = ActrId::from_string_repr("3.service@example.test").unwrap();
        let (client, mut server) = UnixStream::pair().unwrap();
        let gate = Arc::new(SessionGate::default());
        let expected = service.clone();
        let expected_peer = peer.clone();
        let task = tokio::spawn(async move {
            let mut frame = oci::read_frame(&mut server).await.unwrap();
            let Some(Body::Hello(hello)) = frame.body.take() else {
                panic!("expected Hello")
            };
            assert_eq!(hello.actr, Some(expected.clone()));
            frame.body = Some(Body::HelloAck(oci::HelloAck {
                major: hello.major,
                minor: hello.minor,
                capabilities: hello.capabilities,
            }));
            oci::write_frame(&mut server, &frame).await.unwrap();
            for kind in [
                InvocationKind::Start,
                InvocationKind::Ready,
                InvocationKind::Dispatch,
            ] {
                let mut frame = oci::read_frame(&mut server).await.unwrap();
                let Some(Body::Invoke(call)) = frame.body.take() else {
                    panic!("expected invocation")
                };
                assert_eq!(call.kind, kind as i32);
                let response = if kind == InvocationKind::Dispatch {
                    assert_eq!(call.caller, Some(expected_peer.clone()));
                    call.envelope.unwrap().payload.unwrap().to_vec()
                } else {
                    assert_eq!(call.caller, Some(expected.clone()));
                    assert!(call.envelope.is_none());
                    vec![]
                };
                frame.body = Some(Body::InvokeResult(oci::OperationResult::from(Ok(response))));
                oci::write_frame(&mut server, &frame).await.unwrap();
            }
        });
        let mut live = ExternalGuest::start(
            client,
            service.clone(),
            vec!["actr.receive".into()],
            gate.clone(),
        )
        .await
        .unwrap();
        let env = RpcEnvelope {
            direction: Some(Direction::Request as i32),
            timeout_ms: 1000,
            route_key: "example.Service.Call".into(),
            request_id: "one".into(),
            payload: Some(vec![1; 72].into()),
            ..Default::default()
        };
        let ctx = DummyContext::new(service.clone()).with_request_id("one");
        let real = ctx.clone().with_caller_id(peer.clone());
        assert!(
            live.dispatch_authenticated(env.clone(), &real)
                .await
                .is_err()
        );
        gate.grant([1; 32], [2; 16], None, now_ms() + 60_000)
            .unwrap();
        for bad in [
            ctx.clone(),
            ctx.clone().with_caller_id(service),
            ctx.clone()
                .with_caller_id(ActrId::from_string_repr("3.other@example.test").unwrap()),
            real.clone().with_request_id("two"),
            DummyContext::new(peer.clone())
                .with_request_id("one")
                .with_caller_id(peer),
        ] {
            assert!(matches!(
                live.dispatch_authenticated(env.clone(), &bad).await,
                Err(ActrError::PermissionDenied(_))
            ));
        }
        assert_eq!(
            live.dispatch_authenticated(env.clone(), &real)
                .await
                .unwrap(),
            vec![1; 72]
        );
        gate.revoke([1; 32], [2; 16]).unwrap();
        assert!(matches!(
            live.dispatch_authenticated(env, &real).await,
            Err(ActrError::PermissionDenied(_))
        ));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_sequence_irrevocably_closes_a_session() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let mut guest = ExternalGuest {
            service: ActrId::from_string_repr("2.service@example.test").unwrap(),
            gate: Arc::default(),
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
                vec!["actr.receive".into()],
                Arc::default(),
            )
            .await
            .is_err()
        );
        worker.await.unwrap();
    }
}
