// SPDX-License-Identifier: BSD-2-Clause
//! A single-thread-owned client using supplied I/O. The native engine owns all
//! CoAP exchanges, retransmission, Observe, Block1/2, BERT, DTLS and OSCORE.
use std::{
    ffi::{c_void, CString},
    io,
    marker::PhantomData,
    net::{SocketAddr, ToSocketAddrs},
    ptr,
    rc::Rc,
};

use libcoap_sys::*;
use zeroize::Zeroizing;

use crate::{context::ensure_coap_started, types::CoapAddress};

/// Callbacks run synchronously on the client's owner thread. They must not
/// re-enter the client. A false event/persistence result permanently stops it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseDecision {
    Accept,
    Reject,
    /// In message-layer mode acknowledge this response without asking for
    /// a continuation. Otherwise this has the same effect as `Accept`.
    Abandon,
    Stop,
}
/// How [`Client::request`] sizes the request it builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestSize {
    /// At what one message of the session carries
    /// (`coap_session_max_pdu_size`), as upstream `coap_new_pdu` sizes a
    /// request; libcoap sends a larger body as Block1.
    Transmit,
    /// As one whole datagram of at most `maximum` bytes, header included, that
    /// libcoap never splits: a group request has no Block1 exchange.
    Datagram { maximum: usize },
    /// A responder fetch on the multicast UDP socket has the route's wire
    /// maximum and room to insert mandatory continuation options.
    DatagramFollowup { maximum: usize },
}
/// Why [`Client::request`] sent nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    /// libcoap refused the request as too large for the size it is built
    /// at, which is `maximum`: with [`RequestSize::Transmit`] the session's
    /// message size, header excluded, and `observed` is absent, since libcoap
    /// gives no room; with [`RequestSize::Datagram`] the datagram's maximum,
    /// and `observed` is the whole encoded datagram.
    TooLarge {
        maximum: usize,
        observed: Option<usize>,
    },
    Native(&'static str),
}
impl From<&'static str> for RequestError {
    fn from(error: &'static str) -> Self {
        Self::Native(error)
    }
}
/// Result of exact response selection for a message-layer client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseAdmission {
    Ignore,
    Acknowledge,
    Reset,
    Accept,
    /// Admitted head whose selected role permits an Observe registration.
    AcceptObserve,
}
/// Native application write outcome before bytes enter supplied transport.
pub enum ApplicationWrite {
    Written(io::Result<usize>),
    Withdrawn,
}
/// `write`, `write_application`, `verify`, `reserve_sender` and `save_replay`
/// may wait. libcoap has one lock for the process and does not hold it during
/// them, so clients on other threads go on. The other callbacks must not wait.
pub trait Callbacks {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)>;
    fn write(&mut self, bytes: &[u8], peer: Option<SocketAddr>) -> io::Result<usize>;
    fn preflight(&mut self, _token: &[u8], _destination: SocketAddr) -> bool {
        true
    }
    fn write_application(
        &mut self,
        bytes: &[u8],
        _token: &[u8],
        destination: SocketAddr,
        datagram: bool,
    ) -> ApplicationWrite {
        ApplicationWrite::Written(self.write(bytes, datagram.then_some(destination)))
    }
    fn event(&mut self, event: Event) -> bool;
    /// Projection stops at the first option past this configured count.
    fn option_limit(&mut self, _maximum: usize) {}
    fn admit_response(&mut self, _event: &Event, _protected: bool) -> ResponseAdmission {
        ResponseAdmission::Ignore
    }
    fn admit_message(&mut self, event: &Event, protected: bool, _capacity: Capacity) -> ResponseAdmission {
        self.admit_response(event, protected)
    }
    fn outer_request(&mut self, _token: &[u8], _code: u8, _options: Vec<(u16, Vec<u8>)>) -> bool {
        true
    }
    fn outer_copied(&mut self) {}
    fn outer_block(&mut self, _event: Event, _capacity: Capacity, _maximum: usize) -> Option<Outer> {
        None
    }
    fn continuation(&mut self, _capacity: Capacity) -> Option<Continuation> {
        None
    }
    fn continuation_result(&mut self, _result: Result<i32, RequestError>) {}
    fn continuation_refused(&mut self, error: RequestError) {
        self.continuation_result(Err(error));
    }
    fn response(&mut self, event: Event) -> ResponseDecision {
        if self.event(event) {
            ResponseDecision::Accept
        } else {
            ResponseDecision::Stop
        }
    }
    fn verify(&mut self, _chain: &[&[u8]]) -> bool {
        false
    }
    fn reserve_sender(&mut self, _next: u64) -> bool {
        false
    }
    fn save_replay(&mut self, _id: &[u8], _seq: u64, _window: u64, _initial: u8) -> bool {
        false
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Ping,
    QBlock,
    ExtendedToken,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Application(Vec<u8>),
    Internal(Probe),
    Unmatched,
    Session,
}
/// An actual received message and its local target, captured before native side effects.
/// Only the received-message callback can construct this projection.
#[derive(Debug)]
pub struct PeerMessage {
    message_type: u8,
    code: u8,
    message_id: i32,
    token: Vec<u8>,
    options: Vec<(u16, Vec<u8>)>,
    payload: Vec<u8>,
    target: Target,
    peer: SocketAddr,
}
impl PeerMessage {
    pub fn message_type(&self) -> u8 {
        self.message_type
    }

    pub fn code(&self) -> u8 {
        self.code
    }

    pub fn message_id(&self) -> i32 {
        self.message_id
    }

    pub fn token(&self) -> &[u8] {
        &self.token
    }

    pub fn options(&self) -> &[(u16, Vec<u8>)] {
        &self.options
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    /// The native remote-address snapshot at receipt. With supplied I/O this
    /// can be an endpoint label or a SOCKS relay; the transport owner decides
    /// whether it is an observed target peer before using it as evidence.
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }
}
#[derive(Debug)]
pub enum Event {
    Received(PeerMessage),
    Response {
        token: Vec<u8>,
        code: u8,
        message_type: u8,
        mid: i32,
        options: Vec<(u16, Vec<u8>)>,
        payload: Vec<u8>,
        offset: usize,
        total: usize,
        more: bool,
        peer: SocketAddr,
        oscore_ordered: bool,
    },
    Nack {
        token: Vec<u8>,
        reason: u32,
        mid: i32,
    },
    Session {
        code: u32,
    },
}
pub enum Security {
    None,
    Psk {
        identity: Zeroizing<Vec<u8>>,
        key: Zeroizing<Vec<u8>>,
        sni: String,
    },
    Certificate {
        chain: Zeroizing<Vec<u8>>,
        key: Zeroizing<Vec<u8>>,
        sni: String,
    },
}
pub struct Oscore {
    pub configuration: Zeroizing<Vec<u8>>,
    pub sender_next: u64,
    pub replay: Vec<(Vec<u8>, u64, u64, u8)>,
}
pub struct Limits {
    pub maximum_pdu: usize,
    pub maximum_body: usize,
    /// Maximum received option count; outgoing requests have no count quota.
    pub maximum_options: usize,
    pub maximum_retransmit: u16,
    pub ack_timeout_ms: u32,
}

/// Maximum identity payload bytes in the bundled OpenSSL PSK callback. The
/// native callback reserves one byte of PSK_MAX_IDENTITY_LEN for a NUL.
pub const PSK_IDENTITY_MAXIMUM_BYTES: usize = COAP_RUNTIME_PSK_IDENTITY_MAXIMUM_BYTES as usize;
/// Maximum key bytes in the bundled OpenSSL PSK callback (PSK_MAX_PSK_LEN).
pub const PSK_KEY_MAXIMUM_BYTES: usize = COAP_RUNTIME_PSK_KEY_MAXIMUM_BYTES as usize;

/// Largest ACK timeout in milliseconds representable at this retransmission
/// count by the bundled native engine. Zero means no timeout in its domain.
/// The native setter domain is maximum >= 1 and ack_timeout_ms >= 1000.
///
/// coap_session_internal.h's MAX_TRANSMIT_WAIT multiplies
/// `ack_ms * (2^(maximum + 1) - 1) * 1500` as signed C int *before* dividing
/// by 1_000_000. This is the tightest bound in that domain, not a retry quota.
/// It implies maximum <= 9 and ack_ms <= 477_218, hence:
/// - the unsigned-char retry counter and every signed `1 << ...` fit;
/// - coap_net.c's Q6 ACK conversion fits uint16_t (at most 30_542);
/// - all 256 random factors in coap_calc_timeout fit its unsigned intermediates;
/// - timeout << retransmit_cnt, including its unsigned `* 1000` debug expression,
///   fits unsigned int (the shifted timeout is below 1_440_000 ticks);
/// - transmit span/wait, processing delay, RTT and exchange/NON lifetimes fit
///   signed int; their millisecond ticks fit the bundled 64-bit coap_tick_t.
///
/// The runtime-io build fixes ACK_RANDOM_FACTOR at its native default 1.500,
/// Q6/8-bit random arithmetic and 1000 ticks/second on its supported hosts.
pub fn retransmit_ack_timeout_maximum_ms(maximum: u16) -> u32 {
    // A signed C `1 << (maximum + 1)` must not reach its sign bit. This
    // also excludes counts beyond the unsigned-char counter's capacity.
    let shift = u32::from(maximum) + 1;
    if maximum == 0 || shift >= std::ffi::c_int::BITS - 1 {
        return 0;
    }
    let wait_factor = ((1u64 << shift) - 1) * 1500;
    (std::ffi::c_int::MAX as u64 / wait_factor) as u32
}
struct State {
    callbacks: Box<dyn Callbacks>,
    failed: bool,
    maximum_pdu: usize,
    maximum_options: usize,
    selected_response: Option<(*const coap_pdu_t, Event)>,
    maximum_body: usize,
}
/// A controlled pre-release step could not completely hand off its notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseNoticesError {
    PartialFrame,
    NoticeRefused,
    Native,
}

/// Limits for the next application PDU, read without driving the native context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    pub pdu_maximum: usize,
    pub initial_pdu_maximum: usize,
    pub message_maximum: usize,
    pub security_overhead: usize,
    pub reliable: bool,
    pub bert: bool,
    pub receive_bert: bool,
    pub needs_first_response: bool,
}

/// One application-authored request. Only the first request in an operation
/// can ask for native tag insertion.
#[derive(Clone, Copy)]
pub struct Message<'a> {
    pub peer: SocketAddr,
    pub token: &'a [u8],
    pub code: u8,
    pub confirmable: bool,
    pub options: &'a [(u16, Vec<u8>)],
    pub payload: &'a [u8],
}

/// Disposition of an outer block before native decryption.
pub enum Outer {
    /// Reset a rejected CON without settling the outstanding request.
    Reset,
    Fetch {
        token: [u8; 8],
        code: u8,
        confirmable: bool,
        options: Vec<(u16, Vec<u8>)>,
    },
    Complete {
        token: [u8; 8],
        code: u8,
        message_type: u8,
        mid: i32,
        options: Vec<(u16, Vec<u8>)>,
        ciphertext: Vec<u8>,
    },
}

/// A single next attempt selected by the application response callback.
pub struct Continuation {
    pub peer: SocketAddr,
    pub token: [u8; 8],
    pub code: u8,
    pub confirmable: bool,
    pub options: Vec<(u16, Vec<u8>)>,
    pub payload: Vec<u8>,
    pub size: RequestSize,
    pub withdraw_response_token: bool,
    pub acknowledge_first: bool,
}

#[derive(Clone, Copy)]
pub enum TagInsertion {
    Template,
    Initial,
    Upload,
}

/// An allocated PDU before it enters native I/O. The caller can book the
/// actual tag and token before sending it.
pub struct PreparedMessage<'a> {
    pdu: *mut coap_pdu_t,
    peer: SocketAddr,
    session: *mut coap_session_t,
    _owner: PhantomData<&'a Client>,
}

impl PreparedMessage<'_> {
    pub fn request_tag(&self) -> Option<&[u8]> {
        unsafe {
            let mut iterator = std::mem::zeroed();
            let option = coap_check_option(self.pdu, COAP_OPTION_RTAG as u16, &mut iterator);
            (!option.is_null())
                .then(|| std::slice::from_raw_parts(coap_opt_value(option), coap_opt_length(option) as usize))
        }
    }

    pub fn send(mut self) -> Result<i32, RequestError> {
        unsafe {
            let pdu = self.take_pdu();
            let mid = coap_send(self.session, pdu);
            if mid < 0 {
                return Err(send_error(self.session, "request send failed"));
            }
            Ok(mid)
        }
    }

    /// A notice completes only once the supplied output accepts the frame.
    pub fn handoff_notice(mut self, close: bool) -> Result<(), RequestError> {
        unsafe {
            let pdu = self.take_pdu();
            if coap_send_runtime_notice(self.session, pdu, i32::from(close)) < 0 {
                return Err(send_error(self.session, "notice handoff failed"));
            }
            Ok(())
        }
    }

    unsafe fn take_pdu(&mut self) -> *mut coap_pdu_t {
        let pdu = std::mem::replace(&mut self.pdu, ptr::null_mut());
        coap_pdu_set_mid(pdu, i32::from(coap_new_message_id(self.session)));
        coap_pdu_set_runtime_destination(pdu, CoapAddress::from(self.peer).as_raw_address());
        pdu
    }
}

impl Drop for PreparedMessage<'_> {
    fn drop(&mut self) {
        if !self.pdu.is_null() {
            unsafe { coap_delete_pdu(self.pdu) };
        }
    }
}

/// An ordinary native server used by the test adapter's loopback fixtures.
#[cfg(feature = "native-test-adapter")]
pub struct BlockServer {
    context: *mut coap_context_t,
    expected: Box<Vec<u8>>,
    _thread: PhantomData<Rc<()>>,
}

#[cfg(feature = "native-test-adapter")]
impl BlockServer {
    pub fn bind(peer: SocketAddr, expected: Vec<u8>) -> Result<Self, &'static str> {
        ensure_coap_started();
        unsafe {
            let context = coap_new_context(ptr::null());
            if context.is_null() {
                return Err("server context allocation failed");
            }
            let mut server = Self {
                context,
                expected: Box::new(expected),
                _thread: PhantomData,
            };
            coap_context_set_block_mode(context, COAP_BLOCK_USE_LIBCOAP | COAP_BLOCK_SINGLE_BODY);
            if coap_new_endpoint(
                context,
                CoapAddress::from(peer).as_raw_address(),
                coap_proto_t_COAP_PROTO_UDP,
            )
            .is_null()
            {
                return Err("server endpoint bind failed");
            }
            let path = coap_new_str_const(b"roundtrip".as_ptr(), b"roundtrip".len());
            if path.is_null() {
                return Err("server resource path allocation failed");
            }
            let resource = coap_resource_init(path, COAP_RESOURCE_FLAGS_RELEASE_URI as std::ffi::c_int);
            if resource.is_null() {
                coap_delete_str_const(path);
                return Err("server resource allocation failed");
            }
            coap_resource_set_userdata(resource, (&mut *server.expected as *mut Vec<u8>).cast());
            coap_register_handler(resource, coap_request_t_COAP_REQUEST_PUT, Some(test_block_upload));
            coap_register_handler(resource, coap_request_t_COAP_REQUEST_GET, Some(test_block_download));
            coap_add_resource(context, resource);
            Ok(server)
        }
    }

    pub fn poll(&mut self) -> Result<(), &'static str> {
        // The wait only bounds how long the owner waits before checking the
        // fixture's shutdown channel. Socket input is handled immediately.
        if unsafe { coap_io_process(self.context, 25) } < 0 {
            Err("server I/O failed")
        } else {
            Ok(())
        }
    }
}

#[cfg(feature = "native-test-adapter")]
impl Drop for BlockServer {
    fn drop(&mut self) {
        unsafe {
            coap_free_context(self.context);
        }
    }
}

#[cfg(feature = "native-test-adapter")]
unsafe extern "C" fn test_block_upload(
    resource: *mut coap_resource_t,
    _session: *mut coap_session_t,
    request: *const coap_pdu_t,
    _query: *const coap_string_t,
    response: *mut coap_pdu_t,
) {
    let expected = &*coap_resource_get_userdata(resource).cast::<Vec<u8>>();
    let mut data = ptr::null();
    let (mut length, mut offset, mut total) = (0, 0, 0);
    let exact = coap_get_data_large(request, &mut length, &mut data, &mut offset, &mut total) != 0
        && offset == 0
        && length == expected.len()
        && total == length
        && std::slice::from_raw_parts(data, length) == expected.as_slice();
    coap_pdu_set_code(response, if exact { 68 } else { 128 });
}

#[cfg(feature = "native-test-adapter")]
unsafe extern "C" fn test_block_download(
    resource: *mut coap_resource_t,
    session: *mut coap_session_t,
    request: *const coap_pdu_t,
    query: *const coap_string_t,
    response: *mut coap_pdu_t,
) {
    let expected = &*coap_resource_get_userdata(resource).cast::<Vec<u8>>();
    coap_pdu_set_code(response, 69);
    if coap_add_data_large_response(
        resource,
        session,
        request,
        response,
        query,
        42,
        -1,
        1,
        expected.len(),
        expected.as_ptr(),
        None,
        ptr::null_mut(),
    ) != 1
    {
        coap_pdu_set_code(response, 160);
    }
}

pub struct Client {
    context: *mut coap_context_t,
    session: *mut coap_session_t,
    state: Box<State>,
    maximum_body: usize,
    peer: SocketAddr,
    _security: Security,
    _thread: PhantomData<Rc<()>>,
}
impl Client {
    /// Make this context's next direct initial datagram CON holder unavailable.
    #[cfg(feature = "native-test-adapter")]
    pub fn refuse_initial_con_holder_for_tests(&mut self) {
        unsafe extern "C" {
            fn coap_context_test_refuse_initial_con(context: *mut coap_context_t);
        }
        unsafe { coap_context_test_refuse_initial_con(self.context) };
    }

    /// Refuse this context's next normal-close notice build.
    #[cfg(feature = "native-test-adapter")]
    pub fn refuse_close_notice_for_tests(&mut self) {
        unsafe extern "C" {
            fn coap_context_test_refuse_close_notice(context: *mut coap_context_t);
        }
        unsafe { coap_context_test_refuse_close_notice(self.context) };
    }

    /// Refuse the next payload copy into a controlled OSCORE request snapshot.
    #[cfg(feature = "native-test-adapter")]
    pub fn refuse_oscore_snapshot_payload_for_tests(&mut self) {
        unsafe extern "C" {
            fn coap_context_test_refuse_oscore_snapshot_payload(context: *mut coap_context_t);
        }
        unsafe { coap_context_test_refuse_oscore_snapshot_payload(self.context) };
    }

    /// Advance the native receive-state sweep past the idle timeout.
    #[cfg(feature = "native-test-adapter")]
    pub fn expire_block_state_for_tests(&mut self) {
        unsafe extern "C" {
            fn coap_session_test_expire_block_state(session: *mut coap_session_t);
        }
        unsafe { coap_session_test_expire_block_state(self.session) };
    }

    pub fn new(
        peer: SocketAddr,
        tcp: bool,
        security: Security,
        oscore: Option<Oscore>,
        limits: Limits,
        callbacks: Box<dyn Callbacks>,
    ) -> Result<Self, &'static str> {
        Self::open(peer, tcp, security, oscore, limits, callbacks, false)
    }

    /// Keep native message custody and let the supplied owner build each block.
    pub fn message_layer(
        peer: SocketAddr,
        tcp: bool,
        security: Security,
        oscore: Option<Oscore>,
        limits: Limits,
        callbacks: Box<dyn Callbacks>,
    ) -> Result<Self, &'static str> {
        Self::open(peer, tcp, security, oscore, limits, callbacks, true)
    }

    fn open(
        peer: SocketAddr,
        tcp: bool,
        security: Security,
        oscore: Option<Oscore>,
        limits: Limits,
        callbacks: Box<dyn Callbacks>,
        message_layer: bool,
    ) -> Result<Self, &'static str> {
        if !(64..=u32::MAX as usize).contains(&limits.maximum_pdu) || limits.maximum_body == 0 {
            return Err("invalid client limits");
        }
        if limits.ack_timeout_ms < 1000
            || limits.ack_timeout_ms > retransmit_ack_timeout_maximum_ms(limits.maximum_retransmit)
        {
            return Err("retransmission parameters exceed native capacity or are outside the native setter domain");
        }
        if tcp && !matches!(security, Security::None) {
            return Err("supply already verified TLS over the TCP transport");
        }
        match &security {
            Security::Psk { sni, .. } | Security::Certificate { sni, .. } if sni.as_bytes().contains(&0) => {
                return Err("invalid SNI");
            },
            _ => {},
        }
        ensure_coap_started();
        // All native objects and borrowed pointers are owned by this !Send client.
        unsafe {
            let context = coap_new_context(ptr::null());
            if context.is_null() {
                return Err("context allocation failed");
            }
            let state = Box::new(State {
                callbacks,
                failed: false,
                maximum_pdu: limits.maximum_pdu,
                maximum_options: limits.maximum_options,
                selected_response: None,
                maximum_body: limits.maximum_body,
            });
            let mut client = Self {
                context,
                session: ptr::null_mut(),
                state,
                maximum_body: limits.maximum_body,
                peer,
                _security: security,
                _thread: PhantomData,
            };
            let data = (&mut *client.state as *mut State).cast();
            coap_set_app_data(context, data);
            if coap_context_set_runtime_io(context, data, Some(read), Some(write), limits.maximum_pdu) != 1 {
                return Err("controlled I/O unavailable");
            }
            if message_layer {
                if coap_context_set_runtime_message_layer(context) != 1 {
                    return Err("controlled message layer unavailable");
                }
                coap_context_set_runtime_admit_response(context, Some(admit_response));
                coap_context_set_runtime_outer(context, Some(outer));
                coap_context_set_runtime_application_output(context, Some(preflight), Some(write_application));
                coap_context_set_runtime_continuation(context, Some(continuation), Some(continuation_result));
            } else {
                coap_context_set_block_mode(context, COAP_BLOCK_USE_LIBCOAP);
            }
            coap_context_set_csm_max_message_size(context, limits.maximum_pdu as u32);
            coap_register_response_handler(context, Some(response));
            coap_register_nack_handler(context, Some(nack));
            coap_register_event_handler(context, Some(event));
            coap_context_set_runtime_verify(context, Some(verify));
            coap_context_set_runtime_received(context, Some(received));
            let mut conf = ptr::null_mut();
            if let Some(oscore) = &oscore {
                if oscore.sender_next >= (1u64 << 40) {
                    return Err("invalid OSCORE configuration bound");
                }
                conf = coap_new_oscore_conf(
                    coap_str_const_t {
                        length: oscore.configuration.len(),
                        s: oscore.configuration.as_ptr(),
                    },
                    Some(reserve),
                    data,
                    oscore.sender_next,
                );
                if conf.is_null() {
                    return Err("OSCORE configuration rejected");
                }
                coap_context_set_runtime_replay(context, Some(replay));
            }
            let address = CoapAddress::from(peer);
            let proto = if tcp {
                coap_proto_t_COAP_PROTO_TCP
            } else if matches!(client._security, Security::None) {
                coap_proto_t_COAP_PROTO_UDP
            } else {
                coap_proto_t_COAP_PROTO_DTLS
            };
            client.session = match &client._security {
                Security::None => {
                    if conf.is_null() {
                        coap_new_client_session(context, ptr::null(), address.as_raw_address(), proto)
                    } else {
                        coap_new_client_session_oscore(context, ptr::null(), address.as_raw_address(), proto, conf)
                    }
                },
                Security::Psk { identity, key, sni } => {
                    let refusal = if identity.len() > PSK_IDENTITY_MAXIMUM_BYTES {
                        Some("PSK identity exceeds native PSK_MAX_IDENTITY_LEN minus its NUL terminator")
                    } else if key.len() > PSK_KEY_MAXIMUM_BYTES {
                        Some("PSK key exceeds native PSK_MAX_PSK_LEN")
                    } else if identity.is_empty() || key.is_empty() {
                        Some("invalid PSK bounds")
                    } else {
                        None
                    };
                    if let Some(refusal) = refusal {
                        if !conf.is_null() {
                            coap_delete_oscore_conf(conf);
                        }
                        return Err(refusal);
                    }
                    let sni = CString::new(sni.as_str()).map_err(|_| "invalid SNI")?;
                    let mut psk: coap_dtls_cpsk_t = std::mem::zeroed();
                    psk.version = COAP_DTLS_CPSK_SETUP_VERSION as u8;
                    psk.client_sni = sni.as_ptr().cast_mut();
                    psk.psk_info.identity = coap_bin_const_t {
                        length: identity.len(),
                        s: identity.as_ptr(),
                    };
                    psk.psk_info.key = coap_bin_const_t {
                        length: key.len(),
                        s: key.as_ptr(),
                    };
                    if conf.is_null() {
                        coap_new_client_session_psk2(context, ptr::null(), address.as_raw_address(), proto, &mut psk)
                    } else {
                        coap_new_client_session_oscore_psk(
                            context,
                            ptr::null(),
                            address.as_raw_address(),
                            proto,
                            &mut psk,
                            conf,
                        )
                    }
                },
                Security::Certificate { chain, key, sni } => {
                    if chain.len() > 1024 * 1024 || key.len() > 65536 {
                        if !conf.is_null() {
                            coap_delete_oscore_conf(conf);
                        }
                        return Err("invalid certificate bounds");
                    }
                    let sni = CString::new(sni.as_str()).map_err(|_| "invalid SNI")?;
                    let mut pki: coap_dtls_pki_t = std::mem::zeroed();
                    pki.version = COAP_DTLS_PKI_SETUP_VERSION as u8;
                    pki.verify_peer_cert = 1;
                    pki.client_sni = sni.as_ptr().cast_mut();
                    pki.pki_key.key_type = coap_pki_key_t_COAP_PKI_KEY_PEM_BUF;
                    pki.pki_key.key.pem_buf = coap_pki_key_pem_buf_t {
                        ca_cert: ptr::null(),
                        ca_cert_len: 0,
                        public_cert: if chain.is_empty() { ptr::null() } else { chain.as_ptr() },
                        public_cert_len: chain.len(),
                        private_key: if key.is_empty() { ptr::null() } else { key.as_ptr() },
                        private_key_len: key.len(),
                    };
                    if conf.is_null() {
                        coap_new_client_session_pki(context, ptr::null(), address.as_raw_address(), proto, &mut pki)
                    } else {
                        coap_new_client_session_oscore_pki(
                            context,
                            ptr::null(),
                            address.as_raw_address(),
                            proto,
                            &mut pki,
                            conf,
                        )
                    }
                },
            };
            if client.session.is_null() {
                return Err("session creation failed");
            }
            if let Some(oscore) = oscore {
                for (id, seq, window, initial) in oscore.replay {
                    if coap_context_restore_runtime_replay(context, id.as_ptr(), id.len(), seq, window, initial) != 1 {
                        return Err("OSCORE replay restore failed");
                    }
                }
            }
            // Keep the native transmit MTU. The receive allocation bound is not
            // an instruction to send maximum-sized UDP datagrams.
            coap_session_set_max_retransmit(client.session, limits.maximum_retransmit);
            coap_session_set_ack_timeout(
                client.session,
                coap_fixed_point_t {
                    integer_part: (limits.ack_timeout_ms / 1000) as u16,
                    fractional_part: (limits.ack_timeout_ms % 1000) as u16,
                },
            );
            client.check()?;
            Ok(client)
        }
    }

    pub fn ready(&self) -> bool {
        !self.state.failed
            && unsafe { coap_session_get_state(self.session) == coap_session_state_t_COAP_SESSION_STATE_ESTABLISHED }
    }

    #[cfg(feature = "native-test-adapter")]
    pub fn seed_request_tag_for_tests(&mut self, seed: u32) {
        unsafe extern "C" {
            fn coap_session_test_seed_request_tag(session: *mut coap_session_t, seed: u32);
        }
        unsafe { coap_session_test_seed_request_tag(self.session, seed) };
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn capacity(&self) -> Option<Capacity> {
        if self.state.failed {
            return None;
        }
        unsafe { read_capacity(self.session) }
    }

    /// Prepare a single PDU to a known responder. The multicast envelope uses
    /// an exact-sized PDU, just like the whole-datagram path.
    pub fn prepare_message(
        &mut self,
        message: Message<'_>,
        size: RequestSize,
        tag: TagInsertion,
    ) -> Result<PreparedMessage<'_>, RequestError> {
        self.prepare_initial(|trial| trial(message, size, tag, None))
    }

    /// Choose one initial supplied PDU. Each trial sees the same native
    /// sequence and optional tag until its selected PDU enters send.
    pub fn prepare_initial<E>(
        &mut self,
        choose: impl FnOnce(
            &mut dyn FnMut(Message<'_>, RequestSize, TagInsertion, Option<&[u8]>)
                -> Result<(), RequestError>,
        ) -> Result<(), E>,
    ) -> Result<PreparedMessage<'_>, E> {
        let mut selected = None;
        choose(&mut |message, size, tag, echo| {
            assert!(selected.is_none(), "a fitting candidate ends the search");
            if self.capacity().is_none() {
                return Err("message layer not ready".into());
            }
            let pdu = unsafe { build_measured(self.session, message, self.maximum_body, size, tag, echo)? };
            selected = Some(PreparedMessage {
                pdu,
                peer: message.peer,
                session: self.session,
                _owner: PhantomData,
            });
            Ok(())
        })?;
        Ok(selected.expect("the caller selected one fitting message"))
    }

    /// Qualify an already chosen terminal notice under its actual route.
    pub fn prepare_notice(&mut self, message: Message<'_>) -> Result<PreparedMessage<'_>, RequestError> {
        self.prepare_initial(|trial| trial(message, RequestSize::Transmit, TagInsertion::Template, None))
    }

    /// Retry the existing delayed queue after withdrawals or a room wake.
    pub fn resume_output(&mut self) -> Result<(), &'static str> {
        self.check()?;
        if unsafe { coap_session_runtime_resume_output(self.session) } != 1 {
            return Err("message layer output unavailable");
        }
        self.check()
    }

    pub fn check(&self) -> Result<(), &'static str> {
        if self.state.failed {
            Err("controlled client stopped")
        } else {
            Ok(())
        }
    }

    pub fn poll(&mut self) -> Result<(), &'static str> {
        self.check()?;
        unsafe {
            if coap_io_process(self.context, u32::MAX) < 0 {
                self.state.failed = true;
            }
        }
        self.check()
    }

    /// Prepare an external event-loop wait, processing any due native timers.
    ///
    /// `None` means no native timer requires a wake. Otherwise the caller must
    /// poll again within the returned duration, or sooner when supplied I/O,
    /// commands or cancellation become ready. This uses libcoap's event-loop
    /// interface, including its retransmission, DTLS and block-transfer timers.
    pub fn prepare_wait(&mut self) -> Result<Option<std::time::Duration>, &'static str> {
        self.check()?;
        let milliseconds = unsafe {
            let mut now = 0;
            coap_ticks(&mut now);
            if coap_epoll_is_supported() != 0 {
                coap_io_prepare_epoll(self.context, now)
            } else {
                let mut count = 0;
                coap_io_prepare_io(self.context, ptr::null_mut(), 0, &mut count, now)
            }
        };
        self.check()?;
        Ok((milliseconds != 0).then_some(std::time::Duration::from_millis(u64::from(milliseconds))))
    }

    /// The largest request PDU the session transmits, excluding the fixed
    /// header: the transmit MTU (the peer's CSM Max-Message-Size on a reliable
    /// session) less any DTLS overhead, as `coap_session_max_pdu_size` answers.
    pub fn transmit_pdu_maximum(&self) -> usize {
        unsafe { coap_session_max_pdu_size(self.session) }
    }

    /// Builds and sends one request. libcoap decides whether it fits: with
    /// [`RequestSize::Transmit`] the PDU is the session's message size, and a
    /// token and options it cannot hold, or a body for which its room
    /// (`coap_add_data_large_internal`) holds neither the whole body nor one
    /// block, is refused as [`RequestError::TooLarge`]. With
    /// [`RequestSize::Datagram`] the request is one datagram, measured as
    /// libcoap encodes it, of at most `maximum` bytes. Any other refusal is
    /// [`RequestError::Native`].
    pub fn request(
        &mut self,
        token: &[u8],
        code: u8,
        confirmable: bool,
        options: &[(u16, Vec<u8>)],
        payload: Vec<u8>,
        size: RequestSize,
    ) -> Result<i32, RequestError> {
        self.check()?;
        if token.is_empty() || token.len() > 8 || !(1..=7).contains(&code) || payload.len() > self.maximum_body {
            return Err("request limits exceeded".into());
        }
        if options.windows(2).any(|w| w[0].0 > w[1].0) {
            return Err("option limits exceeded".into());
        }
        unsafe {
            coap_session_set_runtime_peer(self.session, CoapAddress::from(self.peer).as_raw_address());
            let pdu = match size {
                RequestSize::Transmit => {
                    // Size the request as upstream `coap_new_pdu` does: libcoap
                    // splits a body into Block1 only beyond this size, so a
                    // receive maximum here would send any smaller body as one
                    // oversized message.
                    let maximum = self.transmit_pdu_maximum();
                    let pdu = bounded(confirmable, code, token, options, maximum)?;
                    coap_pdu_set_mid(pdu, i32::from(coap_new_message_id(self.session)));
                    let body = Box::new(Zeroizing::new(payload));
                    let length = body.len();
                    let pointer = body.as_ptr();
                    let body = Box::into_raw(body);
                    let mut too_large = 0;
                    // Native API invokes release on both the failure and success paths.
                    if coap_add_data_large_runtime_request(
                        self.session,
                        pdu,
                        length,
                        pointer,
                        Some(release),
                        body.cast(),
                        &mut too_large,
                    ) != 1
                    {
                        coap_delete_pdu(pdu);
                        return Err(if too_large != 0 {
                            RequestError::TooLarge {
                                maximum,
                                observed: None,
                            }
                        } else {
                            "body rejected".into()
                        });
                    }
                    pdu
                },
                // Plain data: libcoap starts no Block1 toward a group.
                RequestSize::Datagram { maximum } | RequestSize::DatagramFollowup { maximum } => {
                    let payload = Zeroizing::new(payload);
                    let probe = build_request_pdu(confirmable, code, token, options, 0)?;
                    let added = payload.is_empty() || coap_add_data(probe, payload.len(), payload.as_ptr()) == 1;
                    let used = coap_pdu_runtime_used_size(probe);
                    coap_delete_pdu(probe);
                    if !added {
                        return Err("body rejected".into());
                    }
                    // The four-byte header of a datagram (RFC 7252 section 3).
                    let observed = 4 + used;
                    if observed > maximum {
                        return Err(RequestError::TooLarge {
                            maximum,
                            observed: Some(observed),
                        });
                    }
                    // Built at exactly its size, so libcoap adds nothing to it.
                    let pdu = build_request_pdu(confirmable, code, token, options, used)?;
                    if !payload.is_empty() && coap_add_data(pdu, payload.len(), payload.as_ptr()) != 1 {
                        coap_delete_pdu(pdu);
                        return Err("body rejected".into());
                    }
                    coap_pdu_set_mid(pdu, i32::from(coap_new_message_id(self.session)));
                    pdu
                },
            };
            let mid = coap_send(self.session, pdu);
            self.check()?;
            if mid < 0 {
                Err("request send failed".into())
            } else {
                Ok(mid)
            }
        }
    }

    /// Forget every listed request's native state in one call.
    ///
    /// The call releases NSTART once it has removed an in-flight request, so a
    /// caller ending several requests at once passes all their tokens: a
    /// request delayed behind one of them is then sent, and none of the listed
    /// ones is.
    pub fn forget(&mut self, tokens: &[&[u8]]) -> Result<(), &'static str> {
        self.check()?;
        let tokens = tokens
            .iter()
            .map(|token| coap_bin_const_t {
                length: token.len(),
                s: token.as_ptr(),
            })
            .collect::<Vec<_>>();
        unsafe {
            if coap_session_forget_runtime_tokens(self.session, tokens.as_ptr(), tokens.len()) != 1 {
                return Err("request cancellation failed");
            }
        }
        Ok(())
    }

    /// Hand off eligible cancellation notices before releasing the supplied session.
    pub fn close_notices(&mut self) -> Result<(), CloseNoticesError> {
        let result = unsafe { coap_session_runtime_close_notices(self.session) };
        match result {
            1 => Ok(()),
            -1 => Err(CloseNoticesError::PartialFrame),
            2 => Err(CloseNoticesError::NoticeRefused),
            _ => Err(CloseNoticesError::Native),
        }
    }

    /// Send the observation's one deregistration notice: a NON with Observe 1
    /// and no body, in the registration's method. The caller ends and forgets
    /// the observation without waiting for an answer.
    pub fn cancel_observe(&mut self, token: &[u8]) -> Result<(), &'static str> {
        self.check()?;
        let mut token = token.to_vec();
        unsafe {
            let mut binary = coap_binary_t {
                length: token.len(),
                s: token.as_mut_ptr(),
            };
            if coap_cancel_observe(self.session, &mut binary, coap_pdu_type_t_COAP_MESSAGE_NON) == 0 {
                return Err("observation not active");
            }
        }
        self.check()
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        unsafe {
            coap_register_response_handler(self.context, None);
            coap_register_nack_handler(self.context, None);
            coap_register_event_handler(self.context, None);
            coap_context_set_runtime_received(self.context, None);
            coap_context_set_runtime_admit_response(self.context, None);
            coap_context_set_runtime_outer(self.context, None);
            if !self.session.is_null() {
                coap_session_release(self.session);
            }
            coap_free_context(self.context);
        }
    }
}
fn guarded<T: Copy>(data: *mut c_void, fallback: T, action: impl FnOnce(&mut State) -> T) -> T {
    // Callback data points into the pinned Box<State>, freed only after context.
    let state = unsafe { &mut *data.cast::<State>() };
    if state.failed {
        return fallback;
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(state))) {
        Ok(value) => value,
        Err(_) => {
            state.failed = true;
            fallback
        },
    }
}
unsafe extern "C" fn read(data: *mut c_void, buffer: *mut u8, length: usize, peer: *mut coap_address_t) -> isize {
    guarded(data, -1, |s| {
        match s
            .callbacks
            .read(unsafe { std::slice::from_raw_parts_mut(buffer, length) })
        {
            Ok((n, address)) if n <= length => {
                if let Some(address) = address {
                    if !peer.is_null() {
                        unsafe {
                            *peer = CoapAddress::from(address).into_raw_address();
                        }
                    }
                }
                n as isize
            },
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
            _ => {
                s.failed = true;
                -1
            },
        }
    })
}
unsafe extern "C" fn write(data: *mut c_void, buffer: *const u8, length: usize, peer: *const coap_address_t) -> isize {
    guarded(data, -1, |s| {
        let address = if peer.is_null() {
            None
        } else {
            Some(
                CoapAddress::from(unsafe { &*peer })
                    .to_socket_addrs()
                    .unwrap()
                    .next()
                    .unwrap(),
            )
        };
        match s
            .callbacks
            .write(unsafe { std::slice::from_raw_parts(buffer, length) }, address)
        {
            Ok(n) if n <= length => n as isize,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
            _ => {
                s.failed = true;
                -1
            },
        }
    })
}
unsafe extern "C" fn preflight(
    data: *mut c_void,
    token: *const coap_bin_const_t,
    destination: *const coap_address_t,
) -> std::ffi::c_int {
    guarded(data, 0, |s| unsafe {
        let token = std::slice::from_raw_parts((*token).s, (*token).length);
        let destination = CoapAddress::from(&*destination)
            .to_socket_addrs()
            .unwrap()
            .next()
            .unwrap();
        i32::from(s.callbacks.preflight(token, destination))
    })
}

unsafe extern "C" fn write_application(
    data: *mut c_void,
    buffer: *const u8,
    length: usize,
    token: *const coap_bin_const_t,
    destination: *const coap_address_t,
    datagram: std::ffi::c_int,
) -> isize {
    guarded(data, -1, |s| unsafe {
        let bytes = std::slice::from_raw_parts(buffer, length);
        let token = std::slice::from_raw_parts((*token).s, (*token).length);
        let destination = CoapAddress::from(&*destination)
            .to_socket_addrs()
            .unwrap()
            .next()
            .unwrap();
        match s.callbacks.write_application(bytes, token, destination, datagram != 0) {
            ApplicationWrite::Withdrawn => COAP_RUNTIME_WRITE_VETO as isize,
            ApplicationWrite::Written(Ok(n)) if n <= length => n as isize,
            ApplicationWrite::Written(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => 0,
            _ => {
                s.failed = true;
                -1
            },
        }
    })
}

/// A PDU of `size` holding `token` and `options`. libcoap refuses a token
/// or option the PDU cannot hold as it refuses an allocation, so a refused
/// build is measured without a bound: [`RequestError::TooLarge`] when it
/// is larger than `size`, the native refusal otherwise.
unsafe fn bounded(
    confirmable: bool,
    code: u8,
    token: &[u8],
    options: &[(u16, Vec<u8>)],
    size: usize,
) -> Result<*mut coap_pdu_t, RequestError> {
    match build_request_pdu(confirmable, code, token, options, size) {
        Ok(pdu) => Ok(pdu),
        Err(refused) => {
            let probe = build_request_pdu(confirmable, code, token, options, 0)?;
            let used = coap_pdu_runtime_used_size(probe);
            coap_delete_pdu(probe);
            if used > size {
                Err(RequestError::TooLarge {
                    maximum: size,
                    observed: None,
                })
            } else {
                Err(refused.into())
            }
        },
    }
}

/// A PDU of `size` (0: no bound) holding `token` and `options`.
unsafe fn build_request_pdu(
    confirmable: bool,
    code: u8,
    token: &[u8],
    options: &[(u16, Vec<u8>)],
    size: usize,
) -> Result<*mut coap_pdu_t, &'static str> {
    let pdu = coap_pdu_init(
        if confirmable {
            coap_pdu_type_t_COAP_MESSAGE_CON
        } else {
            coap_pdu_type_t_COAP_MESSAGE_NON
        },
        code.into(),
        0,
        size,
    );
    if pdu.is_null() {
        return Err("request allocation failed");
    }
    if coap_add_token(pdu, token.len(), token.as_ptr()) != 1 {
        coap_delete_pdu(pdu);
        return Err("token rejected");
    }
    for (number, value) in options {
        if coap_add_option(pdu, *number, value.len(), value.as_ptr()) == 0 {
            coap_delete_pdu(pdu);
            return Err("option rejected");
        }
    }
    Ok(pdu)
}

/// Prepare the final option set, then let native size the actual layout.
unsafe fn build_measured(
    session: *mut coap_session_t,
    message: Message<'_>,
    maximum_body: usize,
    size: RequestSize,
    tag: TagInsertion,
    echo: Option<&[u8]>,
) -> Result<*mut coap_pdu_t, RequestError> {
    if message.token.is_empty()
        || message.token.len() > 8
        || !(1..=7).contains(&message.code)
        || message.payload.len() > maximum_body
        || message.options.windows(2).any(|pair| pair[0].0 > pair[1].0)
    {
        return Err("request limits exceeded".into());
    }
    let pdu = build_request_pdu(message.confirmable, message.code, message.token, message.options, 0)?;
    let result = (|| {
        if let Some(echo) = echo {
            if coap_pdu_insert_runtime_echo(pdu, echo.as_ptr(), echo.len()) != 1 {
                return Err("Echo option rejected".into());
            }
        }
        match size {
            RequestSize::Transmit => {
                let mut maximum = 0;
                let mut observed = 0;
                let tag = match tag {
                    TagInsertion::Template => 0,
                    TagInsertion::Initial => 1,
                    TagInsertion::Upload => 2,
                };
                match coap_session_runtime_measure(
                    session, pdu, tag, message.payload.as_ptr(), message.payload.len(),
                    &mut maximum, &mut observed,
                ) {
                    1 => Ok(()),
                    0 => Err(RequestError::TooLarge { maximum, observed: Some(observed) }),
                    _ => Err("request layout rejected".into()),
                }
            },
            RequestSize::Datagram { maximum } | RequestSize::DatagramFollowup { maximum } => {
                let observed = coap_pdu_runtime_used_size(pdu)
                    + 4 + message.payload.len() + usize::from(!message.payload.is_empty());
                if observed > maximum {
                    return Err(RequestError::TooLarge { maximum, observed: Some(observed) });
                }
                if !message.payload.is_empty()
                    && coap_add_data(pdu, message.payload.len(), message.payload.as_ptr()) != 1
                {
                    return Err("body rejected".into());
                }
                Ok(())
            },
        }
    })();
    if let Err(error) = result {
        coap_delete_pdu(pdu);
        return Err(error);
    }
    Ok(pdu)
}

/// The reliable header encodes the length after the token.
pub fn reliable_frame_bytes(headerless: usize, token_length: usize) -> usize {
    let header = match headerless - token_length {
        0..=12 => 2,
        13..=268 => 3,
        269..=65804 => 4,
        _ => 6,
    };
    headerless + header
}

unsafe fn send_error(session: *mut coap_session_t, fallback: &'static str) -> RequestError {
    let observed = coap_session_runtime_oversize(session);
    match read_capacity(session) {
        Some(capacity) if observed > capacity.message_maximum => RequestError::TooLarge {
            maximum: capacity.message_maximum,
            observed: Some(observed),
        },
        _ => fallback.into(),
    }
}

unsafe fn read_capacity(session: *mut coap_session_t) -> Option<Capacity> {
    let mut capacity = std::mem::zeroed::<coap_runtime_capacity_t>();
    (coap_session_runtime_capacity(session, &mut capacity) == 1).then_some(Capacity {
        pdu_maximum: capacity.pdu_maximum,
        initial_pdu_maximum: capacity.initial_pdu_maximum,
        message_maximum: capacity.message_maximum,
        security_overhead: capacity.security_overhead,
        reliable: capacity.reliable != 0,
        bert: capacity.bert != 0,
        receive_bert: capacity.receive_bert != 0,
        needs_first_response: capacity.needs_first_response != 0,
    })
}

unsafe extern "C" fn continuation(
    session: *mut coap_session_t,
    _response: *const coap_pdu_t,
    withdraw: *mut std::ffi::c_int,
    ack_first: *mut std::ffi::c_int,
) -> *mut coap_pdu_t {
    guarded(data(session), ptr::null_mut(), |s| unsafe {
        let Some(capacity) = read_capacity(session) else {
            return ptr::null_mut();
        };
        let Some(next) = s.callbacks.continuation(capacity) else {
            return ptr::null_mut();
        };
        let message = Message {
            peer: next.peer,
            token: &next.token,
            code: next.code,
            confirmable: next.confirmable,
            options: &next.options,
            payload: &next.payload,
        };
        match build_measured(session, message, s.maximum_body, next.size, TagInsertion::Template, None) {
            Ok(pdu) => {
                *withdraw = i32::from(next.withdraw_response_token);
                *ack_first = i32::from(next.acknowledge_first);
                coap_pdu_set_runtime_destination(pdu, CoapAddress::from(next.peer).as_raw_address());
                pdu
            },
            Err(error) => {
                s.callbacks.continuation_refused(error);
                ptr::null_mut()
            },
        }
    })
}

unsafe extern "C" fn continuation_result(
    session: *mut coap_session_t,
    _response: *const coap_pdu_t,
    result: coap_mid_t,
    prepared: std::ffi::c_int,
) {
    guarded(data(session), (), |s| unsafe {
        let result = if result < 0 {
            Err(send_error(session, "request send failed"))
        } else {
            Ok(result)
        };
        if prepared == 0 {
            s.callbacks.continuation_refused(result.expect_err("an unprepared frame cannot send"));
        } else {
            s.callbacks.continuation_result(result);
        }
    })
}

unsafe fn data(session: *mut coap_session_t) -> *mut c_void {
    coap_get_app_data(coap_session_get_context(session))
}
struct Fields {
    token: Vec<u8>,
    options: Vec<(u16, Vec<u8>)>,
    payload: Vec<u8>,
    offset: usize,
    total: usize,
}
unsafe fn read_fields(s: &mut State, pdu: *const coap_pdu_t) -> Option<Fields> {
    let token = coap_pdu_get_token(pdu);
    if token.length > 8 {
        return None;
    }
    let mut iterator: coap_opt_iterator_t = std::mem::zeroed();
    coap_option_iterator_init(pdu, &mut iterator, ptr::null());
    let mut options = Vec::new();
    let mut bytes = 0usize;
    loop {
        let option = coap_option_next(&mut iterator);
        if option.is_null() {
            break;
        }
        let length = coap_opt_length(option) as usize;
        bytes = bytes.saturating_add(length);
        if options.len() >= s.maximum_options {
            s.callbacks.option_limit(s.maximum_options);
            return None;
        }
        if bytes > s.maximum_pdu {
            return None;
        }
        options.push((
            iterator.number,
            std::slice::from_raw_parts(coap_opt_value(option), length).to_vec(),
        ));
    }
    let (mut length, mut offset, mut total) = (0, 0, 0);
    let mut body = ptr::null();
    coap_get_data_large(pdu, &mut length, &mut body, &mut offset, &mut total);
    if length > s.maximum_pdu {
        return None;
    }
    Some(Fields {
        token: if token.length == 0 {
            vec![]
        } else {
            std::slice::from_raw_parts(token.s, token.length).to_vec()
        },
        options,
        payload: if length == 0 {
            vec![]
        } else {
            std::slice::from_raw_parts(body, length).to_vec()
        },
        offset,
        total,
    })
}
unsafe extern "C" fn received(
    session: *mut coap_session_t,
    pdu: *const coap_pdu_t,
    target: coap_runtime_target_t,
    app_token: *const coap_bin_const_t,
) {
    guarded(data(session), (), |s| unsafe {
        let Some(fields) = read_fields(s, pdu) else {
            s.failed = true;
            return;
        };
        let target = match target {
            libcoap_sys::coap_runtime_target_t_COAP_RUNTIME_TARGET_APPLICATION => {
                let token = &*app_token;
                if token.length > 8 {
                    s.failed = true;
                    return;
                }
                Target::Application(if token.length == 0 {
                    vec![]
                } else {
                    std::slice::from_raw_parts(token.s, token.length).to_vec()
                })
            },
            libcoap_sys::coap_runtime_target_t_COAP_RUNTIME_TARGET_PING => Target::Internal(Probe::Ping),
            libcoap_sys::coap_runtime_target_t_COAP_RUNTIME_TARGET_Q_BLOCK => Target::Internal(Probe::QBlock),
            libcoap_sys::coap_runtime_target_t_COAP_RUNTIME_TARGET_EXTENDED_TOKEN => {
                Target::Internal(Probe::ExtendedToken)
            },
            libcoap_sys::coap_runtime_target_t_COAP_RUNTIME_TARGET_SESSION => Target::Session,
            _ => Target::Unmatched,
        };
        let message = PeerMessage {
            message_type: coap_pdu_get_type(pdu) as u8,
            code: coap_pdu_get_code(pdu) as u8,
            message_id: coap_pdu_get_mid(pdu),
            token: fields.token,
            options: fields.options,
            payload: fields.payload,
            target,
            peer: CoapAddress::from(&*coap_session_get_addr_remote(session))
                .to_socket_addrs()
                .unwrap()
                .next()
                .unwrap(),
        };
        if !s.callbacks.event(Event::Received(message)) {
            s.failed = true;
        }
    });
}
unsafe fn response_fields(state: &mut State, session: *mut coap_session_t, pdu: *const coap_pdu_t) -> Option<Event> {
    let fields = read_fields(state, pdu)?;
    let mut block: coap_block_b_t = std::mem::zeroed();
    let more = coap_get_block_b(session, pdu, COAP_OPTION_BLOCK2 as u16, &mut block) != 0 && block.m() != 0;
    Some(Event::Response {
        token: fields.token,
        code: coap_pdu_get_code(pdu) as u8,
        message_type: coap_pdu_runtime_type(pdu) as u8,
        mid: coap_pdu_get_mid(pdu),
        options: fields.options,
        payload: fields.payload,
        offset: fields.offset,
        total: fields.total,
        more,
        oscore_ordered: coap_pdu_runtime_observe_ordered(pdu) != 0,
        peer: CoapAddress::from(&*coap_session_get_addr_remote(session))
            .to_socket_addrs()
            .ok()?
            .next()?,
    })
}

unsafe extern "C" fn outer(
    session: *mut coap_session_t,
    pdu: *const coap_pdu_t,
    next: *mut *mut coap_pdu_t,
) -> std::ffi::c_int {
    let mut reset = false;
    let accepted = guarded(data(session), 0, |s| unsafe {
        if next.is_null() {
            let token = coap_pdu_get_token(pdu);
            if token.length == 0 || token.length > 8 {
                return 0;
            }
            let mut iterator = std::mem::zeroed();
            coap_option_iterator_init(pdu, &mut iterator, ptr::null());
            let mut options = Vec::new();
            loop {
                let option = coap_option_next(&mut iterator);
                if option.is_null() {
                    break;
                }
                if iterator.number != 6 && iterator.number != 23 {
                    let bytes = std::slice::from_raw_parts(coap_opt_value(option), coap_opt_length(option) as usize);
                    options.push((iterator.number, bytes.to_vec()));
                }
            }
            return i32::from(s.callbacks.outer_request(
                std::slice::from_raw_parts(token.s, token.length),
                coap_pdu_get_code(pdu) as u8,
                options,
            ));
        }
        let Some(capacity) = read_capacity(session) else {
            return 0;
        };
        let Some(event) = response_fields(s, session, pdu) else {
            s.failed = true;
            return 0;
        };
        match s.callbacks.outer_block(event, capacity, s.maximum_pdu) {
            None => return 0,
            Some(Outer::Reset) => {
                reset = true;
                return 0;
            },
            Some(Outer::Fetch { token, code, confirmable, options }) => {
                let Ok(fetch) = build_request_pdu(confirmable, code, &token, &options, 0) else {
                    s.callbacks.continuation_refused("outer fetch rejected".into());
                    return 0;
                };
                coap_pdu_set_runtime_destination(fetch, coap_session_get_addr_remote(session));
                *next = fetch;
            },
            Some(Outer::Complete { token, code, message_type, mid, options, ciphertext }) => {
                let complete = (|| {
                    if message_type > 2 || options.iter().any(|(number, _)| *number == 23) {
                        return None;
                    }
                    let full = build_request_pdu(false, code, &token, &options, 0).ok()?;
                    coap_pdu_set_mid(full, mid);
                    coap_pdu_set_type(full, message_type.into());
                    if coap_add_data(full, ciphertext.len(), ciphertext.as_ptr()) != 1 {
                        coap_delete_pdu(full);
                        return None;
                    }
                    Some(full)
                })();
                drop((options, ciphertext));
                s.callbacks.outer_copied();
                let Some(full) = complete else {
                    return 0;
                };
                *next = full;
            },
        }
        1
    });
    // Sending can reenter the write callback. Release the State borrow first.
    if reset {
        unsafe { coap_send_rst(session, pdu) };
    }
    accepted
}

unsafe extern "C" fn admit_response(
    session: *mut coap_session_t,
    pdu: *const coap_pdu_t,
    protected: std::ffi::c_int,
) -> coap_runtime_response_admission_t {
    guarded(
        data(session),
        coap_runtime_response_admission_t_COAP_RUNTIME_RESPONSE_IGNORE,
        |state| unsafe {
            state.selected_response = None;
            let Some(value) = response_fields(state, session, pdu) else {
                state.failed = true;
                return coap_runtime_response_admission_t_COAP_RUNTIME_RESPONSE_IGNORE;
            };
            let admission = match read_capacity(session) {
                Some(capacity) => state.callbacks.admit_message(&value, protected != 0, capacity),
                None => state.callbacks.admit_response(&value, protected != 0),
            };
            match admission {
                ResponseAdmission::Accept => {
                    state.selected_response = Some((pdu, value));
                    coap_runtime_response_admission_t_COAP_RUNTIME_RESPONSE_ACCEPT
                },
                ResponseAdmission::AcceptObserve => {
                    state.selected_response = Some((pdu, value));
                    coap_runtime_response_admission_t_COAP_RUNTIME_RESPONSE_ACCEPT_OBSERVE
                },
                ResponseAdmission::Acknowledge => coap_runtime_response_admission_t_COAP_RUNTIME_RESPONSE_ACK,
                ResponseAdmission::Reset => coap_runtime_response_admission_t_COAP_RUNTIME_RESPONSE_RESET,
                ResponseAdmission::Ignore => coap_runtime_response_admission_t_COAP_RUNTIME_RESPONSE_IGNORE,
            }
        },
    )
}

unsafe extern "C" fn response(
    session: *mut coap_session_t,
    _sent: *const coap_pdu_t,
    pdu: *const coap_pdu_t,
    _mid: coap_mid_t,
) -> coap_response_t {
    guarded(data(session), coap_response_t_COAP_RESPONSE_FAIL, |s| unsafe {
        let value = s.selected_response.take().filter(|(selected, _)| *selected == pdu);
        let Some(mut value) = value
            .map(|(_, value)| value)
            .or_else(|| response_fields(s, session, pdu))
        else {
            s.failed = true;
            return coap_response_t_COAP_RESPONSE_FAIL;
        };
        if let Event::Response { oscore_ordered, .. } = &mut value {
            *oscore_ordered = coap_pdu_runtime_observe_ordered(pdu) != 0;
        }
        match s.callbacks.response(value) {
            ResponseDecision::Accept => coap_response_t_COAP_RESPONSE_OK,
            ResponseDecision::Reject => coap_response_t_COAP_RESPONSE_FAIL,
            ResponseDecision::Abandon => coap_response_t_COAP_RESPONSE_ABANDON,
            ResponseDecision::Stop => {
                s.failed = true;
                coap_response_t_COAP_RESPONSE_FAIL
            },
        }
    })
}
unsafe extern "C" fn nack(
    session: *mut coap_session_t,
    pdu: *const coap_pdu_t,
    reason: coap_nack_reason_t,
    mid: coap_mid_t,
) {
    guarded(data(session), (), |s| {
        let token = if pdu.is_null() {
            coap_bin_const_t {
                length: 0,
                s: ptr::null(),
            }
        } else {
            unsafe { coap_pdu_get_token(pdu) }
        };
        if token.length > 8 {
            s.failed = true;
            return;
        }
        #[allow(
            clippy::unnecessary_cast,
            reason = "bindgen emits signed C enums on MSVC and unsigned C enums elsewhere; preserve the raw bits"
        )]
        let value = Event::Nack {
            token: if token.length == 0 {
                vec![]
            } else {
                unsafe { std::slice::from_raw_parts(token.s, token.length) }.to_vec()
            },
            reason: reason as u32,
            mid,
        };
        if !s.callbacks.event(value) {
            s.failed = true;
        }
    });
}
#[allow(
    clippy::unnecessary_cast,
    reason = "bindgen emits signed C enums on MSVC and unsigned C enums elsewhere; preserve the raw bits"
)]
unsafe extern "C" fn event(session: *mut coap_session_t, code: coap_event_t) -> i32 {
    guarded(data(session), 0, |s| {
        if !s.callbacks.event(Event::Session { code: code as u32 }) {
            s.failed = true;
        }
        0
    })
}
unsafe extern "C" fn release(_session: *mut coap_session_t, data: *mut c_void) {
    drop(Box::from_raw(data.cast::<Zeroizing<Vec<u8>>>()));
}
unsafe extern "C" fn reserve(next: u64, data: *mut c_void) -> i32 {
    guarded(data, 0, |s| {
        let ok = s.callbacks.reserve_sender(next);
        s.failed |= !ok;
        i32::from(ok)
    })
}
unsafe extern "C" fn replay(
    data: *mut c_void,
    id: *const u8,
    length: usize,
    seq: u64,
    window: u64,
    initial: u8,
) -> i32 {
    guarded(data, 0, |s| {
        if length > 7 {
            s.failed = true;
            return 0;
        }
        let ok = s.callbacks.save_replay(
            if length == 0 {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(id, length) }
            },
            seq,
            window,
            initial,
        );
        s.failed |= !ok;
        i32::from(ok)
    })
}
unsafe extern "C" fn verify(data: *mut c_void, certs: *const *const u8, lengths: *const usize, count: usize) -> i32 {
    guarded(data, 0, |s| {
        if count == 0 || count > 16 {
            return 0;
        }
        let certs = unsafe { std::slice::from_raw_parts(certs, count) };
        let lengths = unsafe { std::slice::from_raw_parts(lengths, count) };
        if lengths.iter().any(|n| *n > 65536) {
            return 0;
        }
        let chain = certs
            .iter()
            .zip(lengths)
            .map(|(p, n)| unsafe { std::slice::from_raw_parts(*p, *n) })
            .collect::<Vec<_>>();
        i32::from(s.callbacks.verify(&chain))
    })
}

/// Encode an unsigned CoAP option using the native library.
pub fn encode_uint(value: u64) -> Vec<u8> {
    let mut bytes = [0; 8];
    let length = unsafe { coap_encode_var_safe8(bytes.as_mut_ptr(), bytes.len(), value) };
    bytes[..length as usize].to_vec()
}

#[cfg(test)]
mod controlled_io_tests {
    use super::*;
    struct Idle;
    impl Callbacks for Idle {
        fn read(&mut self, _: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
            Err(io::ErrorKind::WouldBlock.into())
        }

        fn write(&mut self, bytes: &[u8], _: Option<SocketAddr>) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn event(&mut self, _: Event) -> bool {
            true
        }
    }
    fn oscore_configuration(recipients: u8, salt_bytes: usize) -> Vec<u8> {
        let mut configuration = format!(
            "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\nsender_id,hex,\"00\"\nmaster_salt,hex,\"{}\"\n",
            "ab".repeat(salt_bytes)
        );
        for id in 1..=recipients {
            configuration.push_str(&format!("recipient_id,hex,\"{id:02x}\"\n"));
        }
        configuration.into_bytes()
    }
    fn oscore_client(oscore: Oscore) -> Result<Client, &'static str> {
        Client::new(
            "127.0.0.1:5683".parse().unwrap(),
            false,
            Security::None,
            Some(oscore),
            Limits {
                maximum_pdu: 1024,
                maximum_body: 4096,
                maximum_options: 128,
                maximum_retransmit: 4,
                ack_timeout_ms: 2000,
            },
            Box::new(Idle),
        )
    }
    #[test]
    fn oscore_configuration_reaches_the_native_parser_without_a_byte_quota() {
        let configuration = oscore_configuration(1, 2048);
        assert!(configuration.len() > 4096);
        ensure_coap_started();
        unsafe {
            let conf = coap_new_oscore_conf(
                coap_str_const_t {
                    length: configuration.len(),
                    s: configuration.as_ptr(),
                },
                None,
                ptr::null_mut(),
                0,
            );
            assert!(!conf.is_null(), "the native parser accepts the complete configuration");
            coap_delete_oscore_conf(conf);
        }
        let client = oscore_client(Oscore {
            configuration: configuration.into(),
            sender_next: (1u64 << 40) - 1,
            replay: vec![],
        })
        .unwrap();
        assert!(
            client.ready(),
            "native OSCORE key derivation and session creation succeed"
        );
        // The sender sequence's actual OSCORE capacity still governs admission.
        assert_eq!(
            oscore_client(Oscore {
                configuration: oscore_configuration(1, 0).into(),
                sender_next: 1u64 << 40,
                replay: vec![],
            })
            .err(),
            Some("invalid OSCORE configuration bound")
        );
    }
    #[test]
    fn oscore_restores_all_configured_native_recipients() {
        let replay = (1..=17).map(|id| (vec![id], u64::from(id), 3, 0)).collect();
        let client = oscore_client(Oscore {
            configuration: oscore_configuration(17, 0).into(),
            sender_next: 0,
            replay,
        })
        .unwrap();
        assert!(client.ready());
        // Each restore must match a native recipient, including the final one;
        // an unconfigured recipient is still refused by the native restore API.
        assert_eq!(
            oscore_client(Oscore {
                configuration: oscore_configuration(16, 0).into(),
                sender_next: 0,
                replay: (1..=17).map(|id| (vec![id], u64::from(id), 3, 0)).collect(),
            })
            .err(),
            Some("OSCORE replay restore failed")
        );
    }
    #[test]
    fn representable_retransmission_parameters_reach_the_native_session() {
        for (maximum_retransmit, ack_timeout_ms) in [(9, 1000), (1, 477_218)] {
            let client = Client::new(
                "127.0.0.1:5683".parse().unwrap(),
                false,
                Security::None,
                None,
                Limits {
                    maximum_pdu: 1024,
                    maximum_body: 4096,
                    maximum_options: 128,
                    maximum_retransmit,
                    ack_timeout_ms,
                },
                Box::new(Idle),
            )
            .unwrap();
            unsafe {
                assert_eq!(coap_session_get_max_retransmit(client.session), maximum_retransmit);
                let ack = coap_session_get_ack_timeout(client.session);
                assert_eq!(
                    u32::from(ack.integer_part) * 1000 + u32::from(ack.fractional_part),
                    ack_timeout_ms
                );
            }
        }
    }
    #[test]
    fn native_retransmission_arithmetic_fits_at_each_joint_boundary() {
        // Exercise the real native randomized calculation, not another engine.
        unsafe extern "C" {
            fn coap_calc_timeout(session: *mut coap_session_t, random: u8) -> std::ffi::c_uint;
        }
        for (maximum_retransmit, expected) in [
            (1, 477_218),
            (2, 204_522),
            (3, 95_443),
            (4, 46_182),
            (5, 22_724),
            (6, 11_272),
            (7, 5_614),
            (8, 2_801),
            (9, 1_399),
        ] {
            let ack_timeout_ms = retransmit_ack_timeout_maximum_ms(maximum_retransmit);
            assert_eq!(ack_timeout_ms, expected);
            let limits = |ack_timeout_ms| Limits {
                maximum_pdu: 1024,
                maximum_body: 4096,
                maximum_options: 128,
                maximum_retransmit,
                ack_timeout_ms,
            };
            let client = Client::new(
                "127.0.0.1:5683".parse().unwrap(),
                false,
                Security::None,
                None,
                limits(ack_timeout_ms),
                Box::new(Idle),
            )
            .unwrap();
            for random in 0..=255 {
                let ticks = unsafe { coap_calc_timeout(client.session, random) };
                assert!(ticks >= 1000);
                let shifted = ticks.checked_mul(1 << maximum_retransmit).unwrap();
                shifted.checked_mul(1000).unwrap();
            }
            assert!(Client::new(
                "127.0.0.1:5683".parse().unwrap(),
                false,
                Security::None,
                None,
                limits(ack_timeout_ms + 1),
                Box::new(Idle),
            )
            .is_err());
        }
        assert_eq!(retransmit_ack_timeout_maximum_ms(10), 699);
        for maximum in [30, 31, 255, 256, u16::MAX] {
            assert_eq!(retransmit_ack_timeout_maximum_ms(maximum), 0);
        }
    }
    /// A peer the test answers by hand: written packets and events are kept.
    #[derive(Default)]
    struct Wire {
        inbox: std::collections::VecDeque<Vec<u8>>,
        written: Vec<Vec<u8>>,
        events: Vec<Event>,
        option_limit: Option<usize>,
    }
    struct Scripted(Rc<std::cell::RefCell<Wire>>);
    impl Callbacks for Scripted {
        fn option_limit(&mut self, maximum: usize) {
            self.0.borrow_mut().option_limit = Some(maximum);
        }

        fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
            let packet = self.0.borrow_mut().inbox.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok((packet.len(), Some("127.0.0.1:5683".parse().unwrap())))
        }

        fn write(&mut self, bytes: &[u8], _: Option<SocketAddr>) -> io::Result<usize> {
            self.0.borrow_mut().written.push(bytes.to_vec());
            Ok(bytes.len())
        }

        fn event(&mut self, event: Event) -> bool {
            self.0.borrow_mut().events.push(event);
            true
        }

        fn reserve_sender(&mut self, _: u64) -> bool {
            true
        }
    }
    /// A piggybacked 2.05 answering `request` with `options` and `payload`.
    fn answer(request: &[u8], options: &[u8], payload: &[u8]) -> Vec<u8> {
        let token = usize::from(request[0] & 15);
        let mut message = vec![0x60 | token as u8, 69, request[2], request[3]];
        message.extend_from_slice(&request[4..4 + token]);
        message.extend_from_slice(options);
        message.push(0xff);
        message.extend_from_slice(payload);
        message
    }
    fn scripted_client() -> (Rc<std::cell::RefCell<Wire>>, Client) {
        let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
        let client = Client::new(
            "127.0.0.1:5683".parse().unwrap(),
            false,
            Security::None,
            None,
            Limits {
                maximum_pdu: 1024,
                maximum_body: 4096,
                maximum_options: 128,
                maximum_retransmit: 4,
                ack_timeout_ms: 2000,
            },
            Box::new(Scripted(wire.clone())),
        )
        .unwrap();
        (wire, client)
    }
    fn reset(request: &[u8]) -> Vec<u8> {
        vec![0x70, 0, request[2], request[3]]
    }
    #[allow(
        clippy::unnecessary_cast,
        reason = "bindgen emits signed C enums on MSVC and unsigned C enums elsewhere; preserve the raw bits"
    )]
    fn assert_reset_then_nack(events: &[Event], token: &[u8], mid: i32) {
        let index = events.iter().position(|e| matches!(e, Event::Received(_))).unwrap();
        let Event::Received(message) = &events[index] else {
            unreachable!()
        };
        assert_eq!(message.target(), &Target::Application(token.to_vec()));
        assert_eq!(
            (message.message_type(), message.code(), message.message_id()),
            (3, 0, mid)
        );
        assert!(message.token().is_empty());
        assert!(message.options().is_empty());
        assert!(message.payload().is_empty());
        let Event::Nack {
            token: nacked,
            reason,
            mid: nacked_mid,
        } = &events[index + 1]
        else {
            panic!("the received Reset precedes its NACK: {events:?}");
        };
        assert_eq!(nacked, token);
        assert_eq!(*reason, coap_nack_reason_t_COAP_NACK_RST as u32);
        assert_eq!(*nacked_mid, mid);
    }
    #[test]
    fn a_reset_names_the_request_it_answers_before_its_nack() {
        let (wire, mut client) = scripted_client();
        let token = [0x71];
        client
            .request(&token, 1, true, &[], vec![], RequestSize::Transmit)
            .unwrap();
        client.poll().unwrap();
        let sent = wire.borrow().written.last().unwrap().clone();
        wire.borrow_mut().inbox.push_back(reset(&sent));
        client.poll().unwrap();
        assert_reset_then_nack(
            &wire.borrow().events,
            &token,
            i32::from(u16::from_be_bytes([sent[2], sent[3]])),
        );
    }
    #[test]
    fn a_reset_of_a_later_block2_block_names_the_application_token() {
        let (wire, mut client) = scripted_client();
        let token = [0x71];
        client
            .request(&token, 1, true, &[], vec![], RequestSize::Transmit)
            .unwrap();
        let first = wire.borrow().written.last().unwrap().clone();
        wire.borrow_mut()
            .inbox
            .push_back(answer(&first, &[0xd1, 0x0a, 0x08], &[b'a'; 16]));
        client.poll().unwrap();
        let next = wire.borrow().written.last().unwrap().clone();
        assert_ne!(&next[4..4 + usize::from(next[0] & 15)], &token);
        wire.borrow_mut().events.clear();
        wire.borrow_mut().inbox.push_back(reset(&next));
        client.poll().unwrap();
        assert_reset_then_nack(
            &wire.borrow().events,
            &token,
            i32::from(u16::from_be_bytes([next[2], next[3]])),
        );
    }
    // Reads the test's outgoing Block1 option to echo the actual block size.
    fn block1(packet: &[u8]) -> Vec<u8> {
        let mut cursor = 4 + usize::from(packet[0] & 15);
        let mut number = 0usize;
        fn extended(packet: &[u8], cursor: &mut usize, nibble: u8) -> usize {
            match nibble {
                0..=12 => usize::from(nibble),
                13 => {
                    let n = usize::from(packet[*cursor]) + 13;
                    *cursor += 1;
                    n
                },
                14 => {
                    let n = usize::from(u16::from_be_bytes([packet[*cursor], packet[*cursor + 1]])) + 269;
                    *cursor += 2;
                    n
                },
                _ => panic!("invalid option"),
            }
        }
        while cursor < packet.len() && packet[cursor] != 0xff {
            let header = packet[cursor];
            cursor += 1;
            number += extended(packet, &mut cursor, header >> 4);
            let length = extended(packet, &mut cursor, header & 15);
            let value = &packet[cursor..cursor + length];
            cursor += length;
            if number == 27 {
                return value.to_vec();
            }
        }
        panic!("no Block1 option");
    }
    #[test]
    fn a_reset_of_a_later_block1_block_names_the_application_token() {
        let (wire, mut client) = scripted_client();
        let token = [0x71];
        client
            .request(&token, 3, true, &[], vec![b'a'; 2048], RequestSize::Transmit)
            .unwrap();
        let first = wire.borrow().written.last().unwrap().clone();
        let block = block1(&first);
        let mut options = vec![0xd0 | block.len() as u8, 14];
        options.extend(block);
        let mut continued = answer(&first, &options, &[]);
        continued[1] = 95;
        continued.pop(); // no payload marker on the empty 2.31
        wire.borrow_mut().inbox.push_back(continued);
        client.poll().unwrap();
        let next = wire.borrow().written.last().unwrap().clone();
        assert_ne!(&next[2..4], &first[2..4]);
        wire.borrow_mut().events.clear();
        wire.borrow_mut().inbox.push_back(reset(&next));
        client.poll().unwrap();
        assert_reset_then_nack(
            &wire.borrow().events,
            &token,
            i32::from(u16::from_be_bytes([next[2], next[3]])),
        );
    }
    #[test]
    fn a_multicast_non_reset_keeps_its_individual_source_snapshot() {
        let group: SocketAddr = "239.255.0.1:5683".parse().unwrap();
        let source: SocketAddr = "127.0.0.1:5683".parse().unwrap();
        let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
        let mut client = Client::new(
            group,
            false,
            Security::None,
            None,
            Limits {
                maximum_pdu: 1024,
                maximum_body: 4096,
                maximum_options: 128,
                maximum_retransmit: 4,
                ack_timeout_ms: 2000,
            },
            Box::new(Scripted(wire.clone())),
        )
        .unwrap();
        client
            .request(&[0x71], 1, false, &[], vec![], RequestSize::Transmit)
            .unwrap();
        let request = wire.borrow().written.last().unwrap().clone();
        assert_eq!((request[0] >> 4) & 3, 1);
        wire.borrow_mut().inbox.push_back(reset(&request));
        client.poll().unwrap();
        let wire = wire.borrow();
        let message = wire
            .events
            .iter()
            .find_map(|event| match event {
                Event::Received(message) => Some(message),
                _ => None,
            })
            .expect("the native received hook observes the Reset");
        assert_eq!(message.target(), &Target::Unmatched);
        assert_eq!(message.peer(), source);
        assert_ne!(message.peer(), group);
        assert_eq!((message.message_type(), message.code()), (3, 0));
        assert_eq!(
            message.message_id(),
            i32::from(u16::from_be_bytes([request[2], request[3]]))
        );
        assert!(message.token().is_empty());
        assert!(message.options().is_empty());
        assert!(message.payload().is_empty());
    }
    #[test]
    fn an_unknown_reset_names_no_request() {
        let (wire, mut client) = scripted_client();
        let token = [0x71];
        client
            .request(&token, 1, true, &[], vec![], RequestSize::Transmit)
            .unwrap();
        let request = wire.borrow().written.last().unwrap().clone();
        let unknown = u16::from_be_bytes([request[2], request[3]])
            .wrapping_add(1)
            .to_be_bytes();
        wire.borrow_mut().inbox.push_back(vec![0x70, 0, unknown[0], unknown[1]]);
        client.poll().unwrap();
        {
            let wire = wire.borrow();
            let index = wire
                .events
                .iter()
                .position(|e| matches!(e, Event::Received(_)))
                .unwrap();
            let Event::Received(message) = &wire.events[index] else {
                unreachable!()
            };
            assert_eq!(message.target(), &Target::Unmatched);
            assert!(matches!(&wire.events[index+1], Event::Nack { token, .. } if token.is_empty()));
        }
        wire.borrow_mut().inbox.push_back(answer(&request, &[], b"ok"));
        client.poll().unwrap();
        assert!(wire.borrow().events.iter().any(
            |e| matches!(e, Event::Response { token: actual, payload, .. } if actual == &token && payload == b"ok")
        ));
    }
    #[test]
    fn silent_peer_fails_message_layer_setup_at_the_csm_timer() {
        let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
        let mut client = Client::message_layer(
            "127.0.0.1:5683".parse().unwrap(),
            true,
            Security::None,
            None,
            Limits {
                maximum_pdu: 2048,
                maximum_body: 4096,
                maximum_options: 128,
                maximum_retransmit: 2,
                ack_timeout_ms: 1000,
            },
            Box::new(Scripted(wire.clone())),
        )
        .unwrap();
        unsafe { coap_context_set_csm_timeout_ms(client.context, 10) };
        let cutoff = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            client.poll().unwrap();
            assert!(!client.ready());
            if wire.borrow().events.iter().any(|e| matches!(e, Event::Session { code }
                if coap_event_t::try_from(*code) == Ok(coap_event_t_COAP_EVENT_SESSION_FAILED))) {
                break;
            }
            assert!(std::time::Instant::now() < cutoff);
            std::thread::yield_now();
        }
        assert!(wire.borrow().written.iter().any(|p| p.get(1) == Some(&0xe5)));
    }

    #[test]
    fn reliable_client_keeps_the_native_csm_timer_and_accepts_peer_csm() {
        ensure_coap_started();
        let native_timeout_ms = unsafe {
            let context = coap_new_context(ptr::null());
            assert!(!context.is_null());
            let timeout = coap_context_get_csm_timeout_ms(context);
            coap_free_context(context);
            timeout
        };
        let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
        let mut client = Client::new(
            "127.0.0.1:5683".parse().unwrap(),
            true,
            Security::None,
            None,
            Limits {
                maximum_pdu: 1024,
                maximum_body: 4096,
                maximum_options: 128,
                maximum_retransmit: 4,
                ack_timeout_ms: 2000,
            },
            Box::new(Scripted(wire.clone())),
        )
        .unwrap();
        assert_eq!(
            unsafe { coap_context_get_csm_timeout_ms(client.context) },
            native_timeout_ms,
            "the controlled client must inherit the native context's CSM behavior"
        );
        assert!(!client.ready());
        assert!(wire.borrow().written.iter().any(|packet| packet.get(1) == Some(&0xe1)));
        let wait = client.prepare_wait().unwrap().expect("the native CSM timer is pending");
        assert!(wait <= std::time::Duration::from_millis(u64::from(native_timeout_ms)));
        // Independently encoded RFC 8323 CSM: no token, options or payload.
        wire.borrow_mut().inbox.push_back(vec![0x00, 0xe1]);
        client.poll().unwrap();
        assert!(client.ready(), "the peer's CSM establishes the reliable session");
    }
    #[test]
    fn external_wait_preserves_a_silent_peers_retransmission() {
        let (wire, mut client) = scripted_client();
        let token = [0x71];
        client
            .request(&token, 1, true, &[], Vec::new(), RequestSize::Transmit)
            .unwrap();
        assert_eq!(wire.borrow().written.len(), 1);
        let wait = client
            .prepare_wait()
            .unwrap()
            .expect("a CON has a retransmission timer");
        assert!(wait <= std::time::Duration::from_secs(3));
        // Wall clock: libcoap's own retransmission timer is the subject. No
        // input or repeated poll drives it before the returned native wait.
        std::thread::sleep(wait + std::time::Duration::from_millis(1));
        client.poll().unwrap();
        {
            let wire = wire.borrow();
            assert_eq!(wire.written.len(), 2);
            assert_eq!(wire.written[0], wire.written[1]);
        }
        client.forget(&[&token]).unwrap();
    }
    #[allow(
        clippy::unnecessary_cast,
        reason = "bindgen emits signed C enums on MSVC and unsigned C enums elsewhere; preserve the raw bits"
    )]
    fn body_incomplete(events: &[Event], expected: &[u8]) -> bool {
        events.iter().any(|event| {
            matches!(
                event,
                Event::Nack { token, reason, .. }
                    if token == expected && *reason == coap_nack_reason_t_COAP_NACK_BODY_INCOMPLETE as u32
            )
        })
    }
    #[test]
    fn a_streamed_body_that_cannot_complete_fails_its_own_request_without_another() {
        // ETag 7, Block2 0/M/16, Size2 32.
        let first = [0x41, 7, 0xd1, 6, 0x08, 0x51, 32];
        for (case, second) in [
            // The representation changed: ETag 8.
            ("etag", vec![0x41, 8, 0xd1, 6, 0x10, 0x51, 32]),
            // Content-Format 50 where the first block had none.
            ("content-format", vec![0x41, 7, 0x81, 50, 0xb1, 0x10, 0x51, 32]),
            // The first block had an ETag; this one has none.
            ("missing etag", vec![0xd1, 10, 0x10, 0x51, 32]),
        ] {
            let (wire, mut client) = scripted_client();
            client
                .request(
                    &[1],
                    2,
                    true,
                    &[(11, b"report".to_vec())],
                    b"body".to_vec(),
                    RequestSize::Transmit,
                )
                .unwrap();
            client.poll().unwrap();
            let request = wire.borrow().written.last().unwrap().clone();
            assert_eq!(request[1], 2, "{case}: the declared POST");
            wire.borrow_mut().inbox.push_back(answer(&request, &first, &[b'a'; 16]));
            client.poll().unwrap();
            let next = wire.borrow().written.last().unwrap().clone();
            assert_ne!(next, request, "{case}: the second block is requested");
            wire.borrow_mut().inbox.push_back(answer(&next, &second, &[b'b'; 16]));
            client.poll().unwrap();
            client.poll().unwrap();
            let wire = wire.borrow();
            let requests = wire.written.iter().filter(|packet| packet[1] != 0).count();
            assert_eq!(requests, 2, "{case}: nothing is requested again");
            let responses = wire
                .events
                .iter()
                .filter(|e| matches!(e, Event::Response { .. }))
                .count();
            assert_eq!(responses, 1, "{case}: only the first block is delivered");
            assert!(body_incomplete(&wire.events, &[1]), "{case}: {:?}", wire.events);
        }
    }
    /// A message of `kind` (0 CON, 1 NON) with `code` echoing `request`'s token.
    fn message(kind: u8, code: u8, mid: u16, token: &[u8], options: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut message = vec![0x40 | (kind << 4) | token.len() as u8, code];
        message.extend_from_slice(&mid.to_be_bytes());
        message.extend_from_slice(token);
        message.extend_from_slice(options);
        if !payload.is_empty() {
            message.push(0xff);
            message.extend_from_slice(payload);
        }
        message
    }
    /// The Message ID a NON response echoes for libcoap to match its request.
    fn mid_of(packet: &[u8]) -> u16 {
        u16::from_be_bytes([packet[2], packet[3]])
    }
    fn token_of(packet: &[u8]) -> Vec<u8> {
        packet[4..4 + usize::from(packet[0] & 15)].to_vec()
    }
    /// ETag `etag`, Observe `serial` when given, Block2 `number`/M/16 and Size2 32.
    fn block2(etag: u8, serial: Option<u8>, number: u8, more: bool) -> Vec<u8> {
        let mut options = vec![0x41, etag];
        let mut last = 4;
        if let Some(serial) = serial {
            options.extend_from_slice(&[0x21, serial]);
            last = 6;
        }
        options.extend_from_slice(&[0xd1, 23 - 13 - last, (number << 4) | if more { 8 } else { 0 }, 0x51, 32]);
        options
    }
    fn responses_of(wire: &Wire) -> Vec<Vec<u8>> {
        wire.events
            .iter()
            .filter_map(|event| match event {
                Event::Response { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .collect()
    }
    /// Registers an observation on token 1 and answers it with one whole
    /// notification, serial 1.
    fn observing() -> (Rc<std::cell::RefCell<Wire>>, Client) {
        let (wire, mut client) = scripted_client();
        client
            .request(
                &[1],
                1,
                true,
                &[(6, vec![]), (11, b"obs".to_vec())],
                vec![],
                RequestSize::Transmit,
            )
            .unwrap();
        client.poll().unwrap();
        let request = wire.borrow().written.last().unwrap().clone();
        wire.borrow_mut()
            .inbox
            .push_back(answer(&request, &[0x61, 1], b"first"));
        client.poll().unwrap();
        assert_eq!(responses_of(&wire.borrow()), vec![b"first".to_vec()]);
        (wire, client)
    }
    #[test]
    fn a_body_whose_blocks_outrun_tracking_fails_its_own_request_without_another() {
        let (wire, mut client) = scripted_client();
        client
            .request(&[1], 1, true, &[(11, b"large".to_vec())], vec![], RequestSize::Transmit)
            .unwrap();
        client.poll().unwrap();
        // Each answer skips the block asked for, so every block opens a new
        // received range: libcoap tracks three, and the fourth answer overflows.
        for number in [0u8, 2, 4, 6] {
            let request = wire.borrow().written.last().unwrap().clone();
            // ETag 7, Block2 number/M/16, Size2 128.
            let options = [0x41, 7, 0xd1, 6, (number << 4) | 8, 0x51, 128];
            wire.borrow_mut()
                .inbox
                .push_back(answer(&request, &options, &[number; 16]));
            client.poll().unwrap();
        }
        client.poll().unwrap();
        let wire = wire.borrow();
        let requests = wire.written.iter().filter(|packet| packet[1] != 0).count();
        assert_eq!(requests, 4, "the request and one continuation per tracked block");
        let responses = wire
            .events
            .iter()
            .filter(|e| matches!(e, Event::Response { .. }))
            .count();
        assert_eq!(responses, 3, "the overflowing block is not delivered");
        assert!(body_incomplete(&wire.events, &[1]), "{:?}", wire.events);
    }
    #[test]
    fn outgoing_options_are_not_limited_by_the_receive_option_count() {
        let (wire, mut client) = scripted_client();
        let options = vec![(2048, Vec::new()); 129];
        client
            .request(&[1], 1, false, &options, Vec::new(), RequestSize::Transmit)
            .unwrap();
        let wire = wire.borrow();
        assert_eq!(wire.written.len(), 1);
        let packet = &wire.written[0];
        let mut rest = &packet[4 + usize::from(packet[0] & 15)..];
        let mut number = 0;
        let mut received = Vec::new();
        fn extended(nibble: u8, rest: &mut &[u8]) -> u16 {
            match nibble {
                0..=12 => u16::from(nibble),
                13 => {
                    let n = 13 + u16::from(rest[0]);
                    *rest = &rest[1..];
                    n
                },
                14 => {
                    let n = 269 + u16::from_be_bytes([rest[0], rest[1]]);
                    *rest = &rest[2..];
                    n
                },
                _ => panic!("invalid option encoding"),
            }
        }
        // Decode RFC 7252 options independently. libcoap may also add its own
        // Request-Tag; all 129 caller options must follow it without loss.
        while !rest.is_empty() {
            let header = rest[0];
            rest = &rest[1..];
            number += extended(header >> 4, &mut rest);
            let length = usize::from(extended(header & 15, &mut rest));
            let value = rest[..length].to_vec();
            rest = &rest[length..];
            if number == 2048 {
                received.push((number, value));
            }
        }
        assert_eq!(received, options);
    }

    #[test]
    fn psk_native_capacity_reaches_the_peer_without_truncation() {
        use std::net::UdpSocket;

        use crate::crypto::psk::{PskKey, ServerPskContextBuilder};
        struct Datagram(UdpSocket);
        impl Callbacks for Datagram {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
                self.0.recv_from(buffer).map(|(n, peer)| (n, Some(peer)))
            }

            fn write(&mut self, bytes: &[u8], peer: Option<SocketAddr>) -> io::Result<usize> {
                self.0.send_to(bytes, peer.unwrap())
            }

            fn event(&mut self, _: Event) -> bool {
                true
            }
        }
        for (identity_len, key_len) in [(129, 65), (PSK_IDENTITY_MAXIMUM_BYTES, PSK_KEY_MAXIMUM_BYTES)] {
            let identity = vec![b'i'; identity_len];
            let mut key = vec![0x5a; key_len];
            key[key_len - 1] = 0xa7;
            let reservation = UdpSocket::bind("127.0.0.1:0").unwrap();
            let peer = reservation.local_addr().unwrap();
            drop(reservation);
            let mut server = crate::CoapContext::new().unwrap();
            // Only an exact identity selects the complete expected key. A
            // successful Finished verifies that the client used every key byte.
            server
                .set_psk_context(
                    ServerPskContextBuilder::new(PskKey::new(Some("wrong"), vec![0; 16]))
                        .id_key_provider(vec![PskKey::new(Some(identity.clone()), key.clone())])
                        .build(),
                )
                .unwrap();
            server.add_endpoint_dtls(peer).unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let mut client = Client::new(
                peer,
                false,
                Security::Psk {
                    identity: Zeroizing::new(identity),
                    key: Zeroizing::new(key),
                    sni: "localhost".into(),
                },
                None,
                Limits {
                    maximum_pdu: 2048,
                    maximum_body: 4096,
                    maximum_options: 128,
                    maximum_retransmit: 2,
                    ack_timeout_ms: 1000,
                },
                Box::new(Datagram(socket)),
            )
            .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !client.ready() {
                assert!(std::time::Instant::now() < deadline, "DTLS handshake did not complete");
                server.do_io(Some(std::time::Duration::from_millis(1))).unwrap();
                client.poll().unwrap();
            }
        }
    }

    #[test]
    fn drop_sends_native_close_notify_to_the_dtls_peer() {
        use std::net::UdpSocket;
        struct Server(*mut coap_context_t);
        impl Drop for Server {
            fn drop(&mut self) {
                unsafe { coap_free_context(self.0) }
            }
        }
        unsafe extern "C" fn closed(session: *mut coap_session_t, event: coap_event_t) -> i32 {
            if event == coap_event_t_COAP_EVENT_DTLS_CLOSED {
                let data = unsafe { coap_get_app_data(coap_session_get_context(session)) };
                unsafe {
                    (*data.cast::<std::cell::Cell<bool>>()).set(true);
                }
            }
            0
        }
        struct Datagram(UdpSocket);
        impl Callbacks for Datagram {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
                self.0.recv_from(buffer).map(|(n, peer)| (n, Some(peer)))
            }

            fn write(&mut self, bytes: &[u8], peer: Option<SocketAddr>) -> io::Result<usize> {
                self.0.send_to(bytes, peer.unwrap())
            }

            fn event(&mut self, _: Event) -> bool {
                true
            }
        }
        ensure_coap_started();
        let reservation = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = reservation.local_addr().unwrap();
        drop(reservation);
        let received_close = std::cell::Cell::new(false);
        let server = Server(unsafe { coap_new_context(ptr::null()) });
        assert!(!server.0.is_null());
        unsafe {
            coap_set_app_data(
                server.0,
                (&received_close as *const std::cell::Cell<bool>).cast_mut().cast(),
            );
            coap_register_event_handler(server.0, Some(closed));
            assert_eq!(
                coap_context_set_psk(server.0, c"hint".as_ptr(), b"secretPSK".as_ptr(), 9),
                1
            );
            assert!(!coap_new_endpoint(
                server.0,
                CoapAddress::from(peer).as_raw_address(),
                coap_proto_t_COAP_PROTO_DTLS
            )
            .is_null());
        }
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut client = Client::new(
            peer,
            false,
            Security::Psk {
                identity: Zeroizing::new(b"fixture".to_vec()),
                key: Zeroizing::new(b"secretPSK".to_vec()),
                sni: "localhost".into(),
            },
            None,
            Limits {
                maximum_pdu: 2048,
                maximum_body: 4096,
                maximum_options: 128,
                maximum_retransmit: 2,
                ack_timeout_ms: 1000,
            },
            Box::new(Datagram(socket)),
        )
        .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !client.ready() {
            assert!(std::time::Instant::now() < deadline, "DTLS handshake did not complete");
            assert!(unsafe { coap_io_process(server.0, 1) } >= 0);
            client.poll().unwrap();
        }
        drop(client);
        while !received_close.get() {
            assert!(
                std::time::Instant::now() < deadline,
                "peer did not receive DTLS close_notify"
            );
            assert!(unsafe { coap_io_process(server.0, 1) } >= 0);
        }
    }

    #[test]
    fn psk_excess_names_the_native_capacity_before_native_session_creation() {
        for (identity_len, key_len, expected) in [
            (
                PSK_IDENTITY_MAXIMUM_BYTES + 1,
                1,
                "PSK identity exceeds native PSK_MAX_IDENTITY_LEN minus its NUL terminator",
            ),
            (1, PSK_KEY_MAXIMUM_BYTES + 1, "PSK key exceeds native PSK_MAX_PSK_LEN"),
        ] {
            let result = Client::new(
                "127.0.0.1:5684".parse().unwrap(),
                false,
                Security::Psk {
                    identity: Zeroizing::new(vec![b'i'; identity_len]),
                    key: Zeroizing::new(vec![0xa7; key_len]),
                    sni: "localhost".into(),
                },
                None,
                Limits {
                    maximum_pdu: 1024,
                    maximum_body: 4096,
                    maximum_options: 128,
                    maximum_retransmit: 2,
                    ack_timeout_ms: 1000,
                },
                Box::new(Idle),
            );
            assert_eq!(result.err(), Some(expected));
        }
    }

    #[test]
    fn the_supplied_receive_option_limit_still_protects_the_callback() {
        for count in [129, 130] {
            let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
            let mut client = Client::new(
                "127.0.0.1:5683".parse().unwrap(),
                false,
                Security::None,
                None,
                Limits {
                    maximum_pdu: 1024,
                    maximum_body: 4096,
                    maximum_options: 129,
                    maximum_retransmit: 2,
                    ack_timeout_ms: 1000,
                },
                Box::new(Scripted(wire.clone())),
            )
            .unwrap();
            client
                .request(&[1], 1, true, &[], Vec::new(), RequestSize::Transmit)
                .unwrap();
            let request = wire.borrow().written[0].clone();
            let mut options = vec![0xe0, 0x06, 0xf3];
            options.resize(options.len() + count - 1, 0);
            wire.borrow_mut().inbox.push_back(answer(&request, &options, b"ok"));
            let result = client.poll();
            assert_eq!(result.is_ok(), count == 129);
            assert_eq!(wire.borrow().option_limit, (count > 129).then_some(129));
            assert_eq!(
                wire.borrow()
                    .events
                    .iter()
                    .any(|e| matches!(e, Event::Response { options, .. }
                if options.len() == count)),
                count == 129
            );
        }
    }

    #[test]
    fn psk_accepts_short_nonempty_protocol_keys() {
        for key in [
            vec![],
            vec![1],
            b"secretPSK".to_vec(),
            vec![1; 65],
            vec![1; PSK_KEY_MAXIMUM_BYTES + 1],
        ] {
            let valid = !key.is_empty() && key.len() <= PSK_KEY_MAXIMUM_BYTES;
            let result = Client::new(
                "127.0.0.1:5684".parse().unwrap(),
                false,
                Security::Psk {
                    identity: Zeroizing::new(b"fixture".to_vec()),
                    key: Zeroizing::new(key),
                    sni: "localhost".into(),
                },
                None,
                Limits {
                    maximum_pdu: 1024,
                    maximum_body: 4096,
                    maximum_options: 128,
                    maximum_retransmit: 4,
                    ack_timeout_ms: 2000,
                },
                Box::new(Idle),
            );
            assert_eq!(result.is_ok(), valid);
        }
    }
    #[test]
    #[allow(clippy::unnecessary_cast, reason = "bindgen C enums differ on MSVC")]
    fn received_signaling_keeps_fields_and_peer_before_native_disconnect() {
        struct Stream(Rc<std::cell::RefCell<Wire>>);
        impl Callbacks for Stream {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
                let bytes = self.0.borrow_mut().inbox.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
                buffer[..bytes.len()].copy_from_slice(&bytes);
                Ok((bytes.len(), None))
            }

            fn write(&mut self, bytes: &[u8], _: Option<SocketAddr>) -> io::Result<usize> {
                self.0.borrow_mut().written.push(bytes.to_vec());
                Ok(bytes.len())
            }

            fn event(&mut self, event: Event) -> bool {
                self.0.borrow_mut().events.push(event);
                true
            }
        }
        for code in [0xe4, 0xe5] {
            for pending in [false, true] {
                let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
                let peer = "127.0.0.1:5683".parse().unwrap();
                let mut client = Client::new(
                    peer,
                    true,
                    Security::None,
                    None,
                    Limits {
                        maximum_pdu: 1024,
                        maximum_body: 4096,
                        maximum_options: 128,
                        maximum_retransmit: 2,
                        ack_timeout_ms: 1000,
                    },
                    Box::new(Stream(wire.clone())),
                )
                .unwrap();
                wire.borrow_mut().inbox.push_back(vec![0x00, 0xe1]);
                client.poll().unwrap();
                assert!(client.ready());
                if pending {
                    client
                        .request(&[0x71], 1, true, &[], vec![], RequestSize::Transmit)
                        .unwrap();
                    client
                        .request(&[0x72], 1, true, &[], vec![], RequestSize::Transmit)
                        .unwrap();
                }
                wire.borrow_mut().events.clear();
                // RFC 8323 length excludes code/token: raw option 2, raw option 4,
                // then payload. Option 4 is a signaling option, not an ETag.
                wire.borrow_mut()
                    .inbox
                    .push_back(vec![0x70, code, 0x21, 7, 0x21, 9, 0xff, b'o', b'k']);
                client.poll().unwrap();
                let wire = wire.borrow();
                let Event::Received(message) = &wire.events[0] else {
                    panic!("{:#?}", wire.events)
                };
                assert_eq!(message.target(), &Target::Session);
                assert_eq!(message.peer(), peer);
                assert_eq!(message.code(), code);
                assert!(message.token().is_empty());
                assert_eq!(message.options(), &[(2, vec![7]), (4, vec![9])]);
                assert_eq!(message.payload(), b"ok");
                if pending {
                    let nacks = wire
                        .events
                        .iter()
                        .filter_map(|event| match event {
                            Event::Nack { token, reason, .. } => {
                                assert_eq!(*reason, coap_nack_reason_t_COAP_NACK_RST as u32);
                                Some(token.clone())
                            },
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    assert!(!nacks.is_empty());
                    assert!(nacks.iter().all(|token| token == &[0x71] || token == &[0x72]));
                }
                assert!(!client.ready());
            }
        }
    }
    #[test]
    fn supplied_control_backlog_drains_at_its_limit_and_refuses_the_next_pdu() {
        #[derive(Default)]
        struct Stream {
            wire: Wire,
            blocked: bool,
        }
        struct Held(Rc<std::cell::RefCell<Stream>>);
        impl Callbacks for Held {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
                let bytes = self.0.borrow_mut().wire.inbox.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
                buffer[..bytes.len()].copy_from_slice(&bytes);
                Ok((bytes.len(), None))
            }

            fn write(&mut self, bytes: &[u8], _: Option<SocketAddr>) -> io::Result<usize> {
                let mut stream = self.0.borrow_mut();
                if stream.blocked {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                stream.wire.written.push(bytes.to_vec());
                Ok(bytes.len())
            }

            fn event(&mut self, event: Event) -> bool {
                self.0.borrow_mut().wire.events.push(event);
                true
            }
        }

        for extra in [0, 1] {
            let stream = Rc::new(std::cell::RefCell::new(Stream::default()));
            let mut client = Client::message_layer(
                "127.0.0.1:5683".parse().unwrap(),
                true,
                Security::None,
                None,
                Limits {
                    maximum_pdu: 1024,
                    maximum_body: 4096,
                    maximum_options: 128,
                    maximum_retransmit: 2,
                    ack_timeout_ms: 1000,
                },
                Box::new(Held(stream.clone())),
            ).unwrap();
            stream.borrow_mut().wire.inbox.push_back(vec![0, 0xe1]);
            client.poll().unwrap();
            assert!(client.ready());

            let mut held = stream.borrow_mut();
            held.wire.written.clear();
            held.blocked = true;
            drop(held);
            let limit = COAP_RUNTIME_PENDING_CONTROL_PDUS as usize;
            for _ in 0..limit {
                stream.borrow_mut().wire.inbox.push_back(vec![0, 0xe2]);
                client.poll().unwrap();
            }
            // The application's independently admitted entry can still queue.
            client.prepare_message(
                Message {
                    peer: client.peer(),
                    token: &[0x71; 8],
                    code: 1,
                    confirmable: true,
                    options: &[],
                    payload: &[],
                },
                RequestSize::Transmit,
                TagInsertion::Initial,
            ).unwrap().send().unwrap();
            for _ in 0..extra {
                stream.borrow_mut().wire.inbox.push_back(vec![0, 0xe2]);
                client.poll().unwrap();
            }
            let mut held = stream.borrow_mut();
            let refusals = held.wire.events.iter().filter(|event| {
                matches!(event, Event::Session { code }
                    if coap_event_t::try_from(*code) == Ok(coap_event_t_COAP_EVENT_RUNTIME_CONTROL_QUEUE_FULL))
            }).count();
            assert_eq!(refusals, extra);
            held.blocked = false;
            drop(held);
            client.resume_output().unwrap();
            let held = stream.borrow();
            assert_eq!(held.wire.written.len(), limit + 1);
            assert_eq!(held.wire.written[..limit].iter().filter(|bytes| bytes[1] == 0xe3).count(), limit);
            assert_eq!(held.wire.written[limit][1], 1);
        }
    }
    #[test]
    #[cfg(feature = "native-test-adapter")]
    fn supplied_oscore_inbound_reply_keeps_no_token_and_preserves_the_outbound_exchange() {
        struct Protected(Scripted);
        impl Callbacks for Protected {
            fn outer_request(&mut self, token: &[u8], code: u8, options: Vec<(u16, Vec<u8>)>) -> bool {
                assert_eq!(token.len(), 8);
                assert_eq!(code, 2);
                assert!(options.iter().any(|(number, _)| *number == 9));
                true
            }

            fn outer_block(&mut self, event: Event, _: Capacity, _: usize) -> Option<Outer> {
                let Event::Response { token, code, message_type, mid, mut options, payload, .. } = event else {
                    return None;
                };
                if message_type == 0 && payload == [6; 16] {
                    return Some(Outer::Reset);
                }
                if payload == [7; 16] {
                    return Some(Outer::Fetch {
                        token: [0x74; 8], code: 2, confirmable: false,
                        options: vec![(9, vec![]), (23, vec![16])],
                    });
                }
                options.retain(|(number, _)| *number != 23);
                Some(Outer::Complete {
                    token: token.try_into().unwrap(), code, message_type, mid,
                    options, ciphertext: payload,
                })
            }

            fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
                self.0.read(buffer)
            }

            fn write(&mut self, bytes: &[u8], peer: Option<SocketAddr>) -> io::Result<usize> {
                self.0.write(bytes, peer)
            }

            fn event(&mut self, event: Event) -> bool {
                self.0.event(event)
            }

            fn admit_response(&mut self, _: &Event, protected: bool) -> ResponseAdmission {
                if protected { ResponseAdmission::Accept } else { ResponseAdmission::Ignore }
            }

            fn reserve_sender(&mut self, _: u64) -> bool {
                true
            }

            fn save_replay(&mut self, _: &[u8], _: u64, _: u64, _: u8) -> bool {
                true
            }
        }
        type WireState = Rc<std::cell::RefCell<Wire>>;

        fn endpoint(sender: u8, recipient: u8) -> (WireState, Client) {
            let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
            let configuration = format!(
                "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\nsender_id,hex,\"{sender:02x}\"\nrecipient_id,hex,\"{recipient:02x}\"\nrfc8613_b_1_2,bool,false\nrfc8613_b_2,bool,false\n"
            );
            let client = Client::message_layer(
                "127.0.0.1:5683".parse().unwrap(), false, Security::None,
                Some(Oscore { configuration: configuration.into_bytes().into(), sender_next: 0, replay: vec![] }),
                Limits {
                    maximum_pdu: 1024, maximum_body: 4096, maximum_options: 128,
                    maximum_retransmit: 2, ack_timeout_ms: 1000,
                },
                Box::new(Protected(Scripted(wire.clone()))),
            ).unwrap();
            (wire, client)
        }

        fn associations(client: &Client) -> usize {
            unsafe extern "C" {
                fn coap_session_test_oscore_associations(session: *mut coap_session_t) -> usize;
            }
            unsafe { coap_session_test_oscore_associations(client.session) }
        }

        fn request(wire: &WireState, client: &mut Client, token: &[u8; 8], suppressed: bool) -> Vec<u8> {
            let mut options = vec![(11, b"absent".to_vec())];
            if suppressed {
                options.push((258, vec![2]));
            }
            client.prepare_message(
                Message { peer: client.peer(), token, code: 4, confirmable: false,
                    options: &options, payload: &[] },
                RequestSize::Transmit, TagInsertion::Template,
            ).unwrap().send().unwrap();
            wire.borrow_mut().written.pop().unwrap()
        }

        let (local_io, mut local) = endpoint(1, 2);
        let (peer_io, mut peer) = endpoint(2, 1);
        let token = [0x71; 8];
        let outbound = request(&local_io, &mut local, &token, false);
        assert_eq!(associations(&local), 1);

        let reverse = request(&peer_io, &mut peer, &token, false);
        local_io.borrow_mut().inbox.push_back(reverse);
        local.poll().unwrap();
        assert_eq!(associations(&local), 1);
        let answer = local_io.borrow_mut().written.pop().expect("protected native DELETE answer");
        peer_io.borrow_mut().inbox.push_back(answer);
        peer.poll().unwrap();
        assert!(peer_io.borrow().events.iter().any(|event| matches!(event,
            Event::Response { code: 66, token: returned, .. } if returned == &token)));

        let suppressed = request(&peer_io, &mut peer, &[0x72; 8], true);
        local_io.borrow_mut().inbox.push_back(suppressed);
        local.poll().unwrap();
        assert!(local_io.borrow().written.is_empty());
        assert_eq!(associations(&local), 1);

        let mut corrupt = request(&peer_io, &mut peer, &[0x73; 8], false);
        *corrupt.last_mut().unwrap() ^= 1;
        local_io.borrow_mut().inbox.push_back(corrupt);
        local.poll().unwrap();
        assert_eq!(associations(&local), 1);

        peer_io.borrow_mut().inbox.push_back(outbound);
        peer.poll().unwrap();
        let mut answer = peer_io.borrow_mut().written.pop().unwrap();
        let (options, body) = decoded(&answer);
        assert_eq!(options.last().unwrap().0, 9);
        let marker = answer.len() - body.len() - 1;
        let mut first = answer[..marker].to_vec();
        first.extend_from_slice(&[0xd1, 1, 8, 0xff]);
        let mut rejected = first.clone();
        rejected[0] = 0x48;
        rejected[2..4].copy_from_slice(&[0x12, 0x34]);
        rejected.extend_from_slice(&[6; 16]);
        local_io.borrow_mut().inbox.push_back(rejected);
        local.poll().unwrap();
        assert_eq!(local_io.borrow_mut().written.pop().unwrap(), [0x70, 0, 0x12, 0x34]);
        assert_eq!(associations(&local), 1);

        first.extend_from_slice(&[7; 16]);
        local_io.borrow_mut().inbox.push_back(first);
        local.poll().unwrap();
        let fetch = local_io.borrow_mut().written.pop().unwrap();
        assert_eq!(&fetch[4..12], &[0x74; 8]);
        assert_eq!(decoded(&fetch), (vec![(9, vec![]), (23, vec![16])], vec![]));
        assert_eq!(associations(&local), 1);

        // A replacement single block still needs actual authentication.
        answer.splice(marker..marker, [0xd0, 1]);
        local_io.borrow_mut().inbox.push_back(answer);
        local.poll().unwrap();
        assert!(local_io.borrow().events.iter().any(|event| matches!(event,
            Event::Response { code: 66, token: returned, .. } if returned == &token)));
        local.forget(&[&token]).unwrap();
        assert_eq!(associations(&local), 0);
    }
    /// RFC 7252 options of `packet` and its payload, decoded independently.
    fn decoded(packet: &[u8]) -> (Vec<(u16, Vec<u8>)>, Vec<u8>) {
        fn extended(nibble: u8, rest: &mut &[u8]) -> u16 {
            match nibble {
                0..=12 => u16::from(nibble),
                13 => {
                    let n = 13 + u16::from(rest[0]);
                    *rest = &rest[1..];
                    n
                },
                14 => {
                    let n = 269 + u16::from_be_bytes([rest[0], rest[1]]);
                    *rest = &rest[2..];
                    n
                },
                _ => panic!("invalid option encoding"),
            }
        }
        let mut rest = &packet[4 + usize::from(packet[0] & 15)..];
        let mut number = 0;
        let mut options = Vec::new();
        while let Some(&header) = rest.first() {
            rest = &rest[1..];
            if header == 0xff {
                return (options, rest.to_vec());
            }
            number += extended(header >> 4, &mut rest);
            let length = usize::from(extended(header & 15, &mut rest));
            options.push((number, rest[..length].to_vec()));
            rest = &rest[length..];
        }
        (options, Vec::new())
    }
    #[test]
    fn a_request_body_above_the_transmit_mtu_is_sent_as_block1_under_a_larger_receive_maximum() {
        let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
        let mut client = Client::new(
            "127.0.0.1:5683".parse().unwrap(),
            false,
            Security::None,
            None,
            Limits {
                maximum_pdu: 65507,
                maximum_body: 65536,
                maximum_options: 128,
                maximum_retransmit: 4,
                ack_timeout_ms: 2000,
            },
            Box::new(Scripted(wire.clone())),
        )
        .unwrap();
        let mtu = client.transmit_pdu_maximum();
        assert!(mtu < 4000, "the native default transmit MTU: {mtu}");
        let body = (0..=255u8).cycle().take(4000).collect::<Vec<_>>();
        client
            .request(&[0x71], 3, true, &[], body.clone(), RequestSize::Transmit)
            .unwrap();
        let mut received = Vec::new();
        for _ in 0..64 {
            client.poll().unwrap();
            let Some(sent) = wire.borrow_mut().written.pop() else {
                continue;
            };
            assert!(
                sent.len() <= mtu + 4,
                "one datagram within the transmit MTU: {}",
                sent.len()
            );
            let (options, payload) = decoded(&sent);
            let block = options
                .iter()
                .find(|(number, _)| *number == 27)
                .expect("Block1")
                .1
                .clone();
            let value = block.iter().fold(0u32, |v, b| (v << 8) | u32::from(*b));
            assert_eq!(value >> 4, received.len() as u32 / (16 << (value & 7)));
            received.extend_from_slice(&payload);
            let more = value & 8 != 0;
            let token = usize::from(sent[0] & 15);
            let mut reply = vec![0x60 | token as u8, if more { 95 } else { 68 }, sent[2], sent[3]];
            reply.extend_from_slice(&sent[4..4 + token]);
            reply.extend_from_slice(&[0xd0 | block.len() as u8, 14]);
            reply.extend_from_slice(&block);
            wire.borrow_mut().inbox.push_back(reply);
            if !more {
                break;
            }
        }
        assert_eq!(received, body);
        client.poll().unwrap();
        assert!(wire
            .borrow()
            .events
            .iter()
            .any(|e| matches!(e, Event::Response { code: 68, .. })));
    }
    /// Options whose encoding brings an 8-byte token and them to `envelope`
    /// bytes (at least 15 + 269): one elective option, after an empty
    /// `prefix` option when one is given. An empty Location-Query (20) leaves
    /// Block1 a delta of 7; an empty Q-Block1 (19) is one libcoap removes
    /// without Q-Block support before it measures the room.
    fn sized_options(envelope: usize, prefix: Option<u16>) -> Vec<(u16, Vec<u8>)> {
        match prefix {
            Some(number) => vec![(number, Vec::new()), (2048, vec![b'o'; envelope - 15])],
            None => vec![(2048, vec![b'o'; envelope - 13])],
        }
    }
    /// Whether libcoap itself adds `body` to a request of `envelope`,
    /// bypassing the client and sending nothing. Only a refusal leaves no
    /// native state behind.
    fn native_adds(client: &Client, envelope: usize, prefix: Option<u16>, body: &[u8]) -> bool {
        unsafe {
            let Ok(pdu) = build_request_pdu(
                true,
                3,
                &[7; 8],
                &sized_options(envelope, prefix),
                client.transmit_pdu_maximum(),
            ) else {
                return false;
            };
            let added =
                coap_add_data_large_request(client.session, pdu, body.len(), body.as_ptr(), None, ptr::null_mut());
            if added != 1 {
                coap_delete_pdu(pdu);
            }
            added == 1
        }
    }
    #[test]
    fn a_request_is_refused_as_too_large_exactly_where_libcoap_refuses_it() {
        for oscore in [false, true] {
            for prefix in [None, Some(20), Some(19)] {
                // An empty and a 17-byte body that go whole, and a 100-byte one
                // that is split, which crosses both of libcoap's size steps.
                for body in [Vec::new(), vec![b'b'; 17], vec![b'b'; 100]] {
                    let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
                    let mut client = Client::new(
                        "127.0.0.1:5683".parse().unwrap(),
                        false,
                        Security::None,
                        oscore.then(|| Oscore {
                            configuration: oscore_configuration(1, 0).into(),
                            sender_next: 0,
                            replay: vec![],
                        }),
                        Limits {
                            maximum_pdu: 65507,
                            maximum_body: 4096,
                            maximum_options: 128,
                            maximum_retransmit: 4,
                            ack_timeout_ms: 2000,
                        },
                        Box::new(Scripted(wire.clone())),
                    )
                    .unwrap();
                    let pdu = client.transmit_pdu_maximum();
                    let case = format!("oscore {oscore}, prefix {prefix:?}, {} B", body.len());
                    // From one byte more than the message holds, down to the
                    // first envelope the client sends. NON, so NSTART defers
                    // none of them behind another.
                    let mut envelope = pdu + 1;
                    let sent = loop {
                        let before = wire.borrow().written.len();
                        match client.request(
                            &[1; 8],
                            3,
                            false,
                            &sized_options(envelope, prefix),
                            body.clone(),
                            RequestSize::Transmit,
                        ) {
                            Ok(_) => break envelope,
                            Err(refused) => {
                                assert_eq!(
                                    refused,
                                    RequestError::TooLarge {
                                        maximum: pdu,
                                        observed: None
                                    },
                                    "{case}, {envelope} B"
                                );
                                assert_eq!(wire.borrow().written.len(), before, "a refused request writes nothing");
                            },
                        }
                        envelope -= 1;
                        assert!(envelope > pdu - 100, "{case}: nothing sent");
                    };
                    // libcoap's own boundary: it refuses one byte more itself.
                    assert!(!native_adds(&client, sent + 1, prefix, &body), "{case}, {sent} B");
                    if !oscore {
                        let written = wire.borrow().written.last().cloned().unwrap();
                        let (options, payload) = decoded(&written);
                        let split = body.len() > 17;
                        assert_eq!(payload.len(), if split { 16 } else { body.len() }, "{case}");
                        assert_eq!(options.iter().any(|(number, _)| *number == 27), split, "{case}: Block1");
                        assert!(
                            options.iter().all(|(number, _)| *number != 19),
                            "{case}: Q-Block1 removed"
                        );
                    }
                }
            }
        }
    }
    /// A reliable peer the test feeds by hand.
    struct Reliable(Rc<std::cell::RefCell<Wire>>);
    impl Callbacks for Reliable {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
            let packet = self.0.borrow_mut().inbox.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok((packet.len(), None))
        }

        fn write(&mut self, bytes: &[u8], _: Option<SocketAddr>) -> io::Result<usize> {
            self.0.borrow_mut().written.push(bytes.to_vec());
            Ok(bytes.len())
        }

        fn event(&mut self, event: Event) -> bool {
            self.0.borrow_mut().events.push(event);
            true
        }
    }
    #[test]
    fn a_session_whose_reservations_exceed_its_message_size_refuses_every_request() {
        for oscore in [true, false] {
            let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
            // The largest OSCORE identifiers: a 7-byte Sender ID and a 32-byte ID Context.
            let configuration = format!(
                "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\nsender_id,hex,\"{}\"\nid_context,hex,\"{}\"\nrecipient_id,hex,\"01\"\n",
                "11".repeat(7),
                "22".repeat(32)
            );
            let mut client = Client::new(
                "127.0.0.1:5683".parse().unwrap(),
                true,
                Security::None,
                oscore.then(|| Oscore {
                    configuration: configuration.into_bytes().into(),
                    sender_next: 0,
                    replay: vec![],
                }),
                Limits {
                    maximum_pdu: 1024,
                    maximum_body: 4096,
                    maximum_options: 128,
                    maximum_retransmit: 4,
                    ack_timeout_ms: 2000,
                },
                Box::new(Reliable(wire.clone())),
            )
            .unwrap();
            // RFC 8323 CSM with Max-Message-Size 64, libcoap's floor.
            wire.borrow_mut().inbox.push_back(vec![0x20, 0xe1, 0x21, 64]);
            client.poll().unwrap();
            assert!(client.ready(), "the peer's CSM establishes the session");
            let before = wire.borrow().written.len();
            let result = client.request(&[1; 8], 1, true, &[], Vec::new(), RequestSize::Transmit);
            if oscore {
                // 61 bytes less Echo (43) and OSCORE (58) leaves no room at
                // all, and libcoap refuses even an empty body.
                assert_eq!(
                    result,
                    Err(RequestError::TooLarge {
                        maximum: client.transmit_pdu_maximum(),
                        observed: None
                    })
                );
                assert_eq!(wire.borrow().written.len(), before, "a refused request writes nothing");
            } else {
                result.unwrap();
                assert_eq!(wire.borrow().written.len(), before + 1, "the request is written");
            }
        }
    }
    #[test]
    fn a_group_request_is_one_whole_datagram_and_never_block1() {
        let (wire, mut client) = scripted_client();
        let body = (0..=255u8).cycle().take(4000).collect::<Vec<_>>();
        let whole = 4 + 8 + 1 + body.len();
        assert_eq!(
            client.request(
                &[1; 8],
                3,
                false,
                &[],
                body.clone(),
                RequestSize::Datagram { maximum: whole - 1 }
            ),
            Err(RequestError::TooLarge {
                maximum: whole - 1,
                observed: Some(whole)
            })
        );
        assert!(wire.borrow().written.is_empty(), "a refused request writes nothing");
        client
            .request(
                &[1; 8],
                3,
                false,
                &[],
                body.clone(),
                RequestSize::Datagram { maximum: whole },
            )
            .unwrap();
        let wire = wire.borrow();
        assert_eq!(wire.written.len(), 1);
        let sent = &wire.written[0];
        assert_eq!(sent.len(), whole, "one datagram holds the whole request");
        let (options, payload) = decoded(sent);
        assert!(
            options.iter().all(|(number, _)| *number != 27),
            "no Block1: {options:?}"
        );
        assert_eq!(payload, body);
    }
    #[test]
    fn supplied_tcp_pdu_uses_the_runtime_receive_maximum() {
        struct Stream {
            input: std::io::Cursor<Vec<u8>>,
            received: Rc<std::cell::Cell<usize>>,
        }
        impl Callbacks for Stream {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
                use std::io::Read;
                let n = self.input.read(buffer)?;
                if n == 0 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Ok((n, None))
            }

            fn write(&mut self, bytes: &[u8], _: Option<SocketAddr>) -> io::Result<usize> {
                Ok(bytes.len())
            }

            #[allow(
                clippy::unnecessary_cast,
                reason = "bindgen emits signed C enums on MSVC and unsigned C enums elsewhere; preserve the raw bits"
            )]
            fn event(&mut self, event: Event) -> bool {
                match event {
                    Event::Response { payload, .. } => self.received.set(payload.len()),
                    Event::Session { code }
                        if code == coap_event_t_COAP_EVENT_TCP_CLOSED as u32
                            || code == coap_event_t_COAP_EVENT_TCP_FAILED as u32
                            || code == coap_event_t_COAP_EVENT_SESSION_FAILED as u32 =>
                    {
                        return false
                    },
                    _ => {},
                }
                true
            }
        }
        let maximum = 9 * 1024 * 1024;
        for payload_size in [8 * 1024 * 1024 + 512, maximum + 1] {
            // RFC 8323: CSM, then a 2.05 with token 1 and a payload. The
            // length field excludes its header, code and token.
            let mut input = vec![0x00, 0xe1];
            input.push(0xf1);
            input.extend_from_slice(&((payload_size + 1 - 65805) as u32).to_be_bytes());
            input.extend_from_slice(&[69, 1, 0xff]);
            input.resize(input.len() + payload_size, 0x5a);
            let received = Rc::new(std::cell::Cell::new(0));
            let mut client = Client::new(
                "127.0.0.1:5683".parse().unwrap(),
                true,
                Security::None,
                None,
                Limits {
                    maximum_pdu: maximum,
                    maximum_body: maximum,
                    maximum_options: 128,
                    maximum_retransmit: 2,
                    ack_timeout_ms: 1000,
                },
                Box::new(Stream {
                    input: std::io::Cursor::new(input),
                    received: received.clone(),
                }),
            )
            .unwrap();
            // Register the exchange before its hand-authored response arrives.
            client
                .request(&[1], 1, false, &[], Vec::new(), RequestSize::Transmit)
                .unwrap();
            let mut failed = false;
            for _ in 0..(payload_size / 64 + 1024) {
                if client.poll().is_err() {
                    failed = true;
                    break;
                }
                if received.get() != 0 {
                    break;
                }
            }
            if payload_size < maximum {
                assert!(!failed, "a PDU within the configured maximum must be accepted");
                assert_eq!(received.get(), payload_size);
            } else {
                assert!(failed, "a PDU above the configured maximum must be refused");
                assert_eq!(received.get(), 0);
            }
        }
    }
    #[test]
    fn supplied_io_polls_without_native_socket_descriptors() {
        for tcp in [false, true] {
            let mut client = Client::new(
                "127.0.0.1:5683".parse().unwrap(),
                tcp,
                Security::None,
                None,
                Limits {
                    maximum_pdu: 1024,
                    maximum_body: 4096,
                    maximum_options: 128,
                    maximum_retransmit: 4,
                    ack_timeout_ms: 2000,
                },
                Box::new(Idle),
            )
            .unwrap();
            for _ in 0..3 {
                client.poll().unwrap();
            }
        }
    }

    /// The requests written from `from` on (empty ACKs and Resets excluded).
    fn requests_after(wire: &Wire, from: usize) -> Vec<Vec<u8>> {
        wire.written[from..]
            .iter()
            .filter(|packet| (1..32).contains(&packet[1]))
            .cloned()
            .collect()
    }
    /// `packet` is the one deregistration notice: a NON in `code` on `token`
    /// with Observe 1, no payload, and no option describing a body.
    fn assert_notice(packet: &[u8], code: u8, token: &[u8]) {
        assert_eq!(packet[0] >> 4 & 3, 1, "the notice is a NON");
        assert_eq!(packet[1], code, "the notice keeps the registration's method");
        assert_eq!(token_of(packet), token, "the notice's token on the wire");
        assert_bodyless(packet);
    }
    fn assert_bodyless(packet: &[u8]) {
        let (options, payload) = decoded(packet);
        assert!(payload.is_empty(), "the notice carries no body");
        assert!(options.contains(&(6, vec![1])), "Observe 1: {options:?}");
        assert!(
            !options.iter().any(|(number, _)| matches!(number, 19 | 27 | 60)),
            "no Block1, Q-Block1 or Size1: {options:?}"
        );
    }
    /// The piggybacked 4.01 asking `request` to be resent with Echo `value`.
    fn echo_challenge(request: &[u8], value: &[u8]) -> Vec<u8> {
        // Echo is option 252: delta 13 + 239, then the value's length.
        let mut options = vec![0xd0 | value.len() as u8, 239];
        options.extend_from_slice(value);
        let mut challenge = answer(request, &options, &[]);
        challenge[1] = 129;
        challenge.pop();
        challenge
    }
    /// Registers an observation on `token` with `code` and `body`, answering
    /// each Block1 block with 2.31 and the completing request with Observe 1.
    /// With `echo_final`, the completing request is first answered 4.01 Echo.
    /// Answers the token the peer registered.
    fn register(
        wire: &Rc<std::cell::RefCell<Wire>>,
        client: &mut Client,
        token: &[u8],
        code: u8,
        body: Vec<u8>,
        echo_final: bool,
    ) -> (Vec<u8>, usize) {
        client
            .request(token, code, true, &[(6, vec![])], body, RequestSize::Transmit)
            .unwrap();
        client.poll().unwrap();
        let mut blocks = 0;
        let mut echoed = !echo_final;
        loop {
            let sent = wire.borrow().written.last().unwrap().clone();
            blocks += 1;
            let more = decoded(&sent)
                .0
                .iter()
                .find(|(number, _)| *number == 27)
                .is_some_and(|(_, value)| value.last().is_some_and(|last| last & 8 != 0));
            if more {
                let block = block1(&sent);
                let mut options = vec![0xd0 | block.len() as u8, 14];
                options.extend(block);
                let mut continued = answer(&sent, &options, &[]);
                continued[1] = 95;
                continued.pop();
                wire.borrow_mut().inbox.push_back(continued);
            } else if !echoed {
                echoed = true;
                wire.borrow_mut().inbox.push_back(echo_challenge(&sent, b"fresh"));
            } else {
                wire.borrow_mut().inbox.push_back(answer(&sent, &[0x61, 1], b"first"));
                client.poll().unwrap();
                return (token_of(&sent), blocks);
            }
            client.poll().unwrap();
        }
    }
    /// Deregisters `token` as Boundless does (notice, then forget) and answers
    /// the requests written for it.
    fn deregister(wire: &Rc<std::cell::RefCell<Wire>>, client: &mut Client, token: &[u8]) -> Vec<Vec<u8>> {
        let from = wire.borrow().written.len();
        client.cancel_observe(token).unwrap();
        client.forget(&[token]).unwrap();
        client.poll().unwrap();
        requests_after(&wire.borrow(), from)
    }
    #[test]
    fn a_get_observation_is_deregistered_by_one_bodyless_non_on_its_token() {
        let (wire, mut client) = observing();
        let notices = deregister(&wire, &mut client, &[1]);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_notice(&notices[0], 1, &[1]);
    }
    #[test]
    fn a_get_observation_resent_with_echo_is_deregistered_on_the_echo_token() {
        let (wire, mut client) = scripted_client();
        let (registered, _) = register(&wire, &mut client, &[2], 1, vec![], true);
        assert_ne!(registered, [2], "the Echo resend draws a new token");
        let notices = deregister(&wire, &mut client, &[2]);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_notice(&notices[0], 1, &registered);
    }
    #[test]
    fn an_observation_re_registered_through_echo_on_a_continuation_is_deregistered_on_the_new_token() {
        let (wire, mut client) = scripted_client();
        client
            .request(&[3], 1, false, &[(6, vec![])], vec![], RequestSize::Transmit)
            .unwrap();
        client.poll().unwrap();
        let registration = wire.borrow().written.last().unwrap().clone();
        // The registration is established by a Block2 first block.
        wire.borrow_mut().inbox.push_back(message(
            1,
            69,
            mid_of(&registration),
            &[3],
            &block2(7, Some(1), 0, true),
            &[b'a'; 16],
        ));
        client.poll().unwrap();
        let continuation = wire.borrow().written.last().unwrap().clone();
        assert_eq!(continuation[0] >> 4 & 3, 1, "the continuation of a NON is a NON");
        assert!(!decoded(&continuation).0.iter().any(|(number, _)| *number == 6));
        let mut options = vec![0xd5, 239];
        options.extend_from_slice(b"fresh");
        wire.borrow_mut().inbox.push_back(message(
            1,
            129,
            mid_of(&continuation),
            &token_of(&continuation),
            &options,
            &[],
        ));
        client.poll().unwrap();
        let resent = wire.borrow().written.last().unwrap().clone();
        let resent_options = decoded(&resent).0;
        assert!(
            resent_options.contains(&(6, vec![])),
            "the saved registration is resent: {resent_options:?}"
        );
        assert!(resent_options.iter().any(|(number, _)| *number == 252));
        let registered = token_of(&resent);
        assert_ne!(registered, [3]);
        wire.borrow_mut()
            .inbox
            .push_back(message(1, 69, mid_of(&resent), &registered, &[0x61, 2], b"whole"));
        client.poll().unwrap();
        let notices = deregister(&wire, &mut client, &[3]);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_notice(&notices[0], 1, &registered);
    }
    #[test]
    fn a_multi_block_fetch_observation_is_deregistered_by_one_bodyless_fetch_on_its_final_block_token() {
        let (wire, mut client) = scripted_client();
        let (registered, blocks) = register(&wire, &mut client, &[4], 5, vec![b'q'; 2500], false);
        assert!(blocks >= 3, "the selector needs three blocks: {blocks}");
        assert_ne!(registered, [4]);
        let notices = deregister(&wire, &mut client, &[4]);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_notice(&notices[0], 5, &registered);
        // A late 2.31 for the notice continues no upload.
        let from = wire.borrow().written.len();
        let mut continued = message(1, 95, mid_of(&notices[0]), &registered, &[0xd1, 14, 0x0e], &[]);
        continued[0] = 0x50 | registered.len() as u8;
        wire.borrow_mut().inbox.push_back(continued);
        client.poll().unwrap();
        assert!(requests_after(&wire.borrow(), from).is_empty());
    }
    #[test]
    fn a_fetch_whose_final_block_was_resent_with_echo_gets_one_bodyless_notice() {
        // Its token is not asserted: libcoap saves no token for an Echo resend
        // of a Block1 block, a best-effort case Boundless accepts.
        let (wire, mut client) = scripted_client();
        let _ = register(&wire, &mut client, &[5], 5, vec![b'q'; 2500], true);
        let notices = deregister(&wire, &mut client, &[5]);
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0][1], 5);
        assert_bodyless(&notices[0]);
    }
    #[test]
    fn a_reset_for_a_non_frees_no_nstart_slot() {
        let (wire, mut client) = scripted_client();
        client
            .request(&[0x0a], 1, false, &[], vec![], RequestSize::Transmit)
            .unwrap();
        client
            .request(&[0x0b], 1, true, &[], vec![], RequestSize::Transmit)
            .unwrap();
        client
            .request(&[0x0c], 1, true, &[], vec![], RequestSize::Transmit)
            .unwrap();
        client.poll().unwrap();
        let sent = wire.borrow().written.clone();
        assert_eq!(
            sent.iter().map(|packet| token_of(packet)).collect::<Vec<_>>(),
            [vec![0x0a], vec![0x0b]],
            "C waits behind B (NSTART 1)"
        );
        wire.borrow_mut().inbox.push_back(reset(&sent[0]));
        client.poll().unwrap();
        assert!(
            !wire.borrow().written.iter().any(|packet| token_of(packet) == [0x0c]),
            "a Reset for the NON leaves C delayed behind B"
        );
        wire.borrow_mut().inbox.push_back(answer(&sent[1], &[], b"b"));
        client.poll().unwrap();
        assert_eq!(
            token_of(wire.borrow().written.last().unwrap()),
            [0x0c],
            "B's answer frees the slot for C"
        );
    }
    #[test]
    fn forgetting_an_in_flight_con_sends_the_request_delayed_behind_it() {
        let (wire, mut client) = scripted_client();
        for token in [0x0a, 0x0b] {
            client
                .request(&[token], 1, true, &[], vec![], RequestSize::Transmit)
                .unwrap();
        }
        client.poll().unwrap();
        assert_eq!(wire.borrow().written.len(), 1);
        client.forget(&[&[0x0a]]).unwrap();
        assert_eq!(token_of(wire.borrow().written.last().unwrap()), [0x0b]);
        assert_eq!(wire.borrow().written.len(), 2);
    }
    #[test]
    fn forgetting_several_requests_at_once_sends_none_of_them() {
        let (wire, mut client) = scripted_client();
        for token in [0x0a, 0x0b, 0x0c] {
            client
                .request(&[token], 1, true, &[], vec![], RequestSize::Transmit)
                .unwrap();
        }
        client.poll().unwrap();
        assert_eq!(wire.borrow().written.len(), 1);
        client.forget(&[&[0x0a], &[0x0b]]).unwrap();
        let written = wire
            .borrow()
            .written
            .iter()
            .map(|packet| token_of(packet))
            .collect::<Vec<_>>();
        assert_eq!(written, [vec![0x0a], vec![0x0c]], "C is sent and B never is");
    }
    /// A client whose callback waits. It is on its own thread, as every client
    /// Boundless runs is.
    mod waiting {
        use std::{
            net::UdpSocket,
            sync::mpsc::{channel, Receiver, Sender},
            thread,
            time::Duration,
        };

        use super::*;

        /// Reports a hang and is no part of what is tested.
        const HANG: Duration = Duration::from_secs(10);

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum At {
            Verify,
            Reserve,
            Replay,
            Write,
        }
        struct Gate {
            at: At,
            entered: Sender<()>,
            release: Receiver<()>,
        }
        struct Waiting {
            wire: Scripted,
            socket: Option<UdpSocket>,
            gate: Option<Gate>,
        }
        impl Waiting {
            fn reach(&mut self, at: At) {
                if let Some(gate) = self.gate.take_if(|gate| gate.at == at) {
                    gate.entered.send(()).unwrap();
                    // The test releases it by dropping the sender.
                    let _ = gate.release.recv();
                }
            }
        }
        impl Callbacks for Waiting {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
                match &self.socket {
                    Some(socket) => socket.recv_from(buffer).map(|(n, peer)| (n, Some(peer))),
                    None => self.wire.read(buffer),
                }
            }

            fn write(&mut self, bytes: &[u8], peer: Option<SocketAddr>) -> io::Result<usize> {
                self.reach(At::Write);
                match &self.socket {
                    Some(socket) => socket.send_to(bytes, peer.unwrap()),
                    None => self.wire.write(bytes, peer),
                }
            }

            fn event(&mut self, event: Event) -> bool {
                self.wire.event(event)
            }

            fn verify(&mut self, _: &[&[u8]]) -> bool {
                self.reach(At::Verify);
                true
            }

            fn reserve_sender(&mut self, _: u64) -> bool {
                self.reach(At::Reserve);
                true
            }

            fn save_replay(&mut self, _: &[u8], _: u64, _: u64, _: u8) -> bool {
                self.reach(At::Replay);
                true
            }
        }
        const LIMITS: Limits = Limits {
            maximum_pdu: 4096,
            maximum_body: 4096,
            maximum_options: 128,
            maximum_retransmit: 2,
            ack_timeout_ms: 1000,
        };

        fn protected(sender: u8, recipient: u8, gate: Option<Gate>) -> (Rc<std::cell::RefCell<Wire>>, Client) {
            let wire = Rc::new(std::cell::RefCell::new(Wire::default()));
            let configuration = format!(
                "master_secret,hex,\"0102030405060708090a0b0c0d0e0f10\"\nsender_id,hex,\"{sender:02x}\"\nrecipient_id,hex,\"{recipient:02x}\"\nrfc8613_b_1_2,bool,false\nrfc8613_b_2,bool,false\n"
            );
            let client = Client::message_layer(
                "127.0.0.1:5683".parse().unwrap(),
                false,
                Security::None,
                Some(Oscore {
                    configuration: configuration.into_bytes().into(),
                    sender_next: 0,
                    replay: vec![],
                }),
                LIMITS,
                Box::new(Waiting {
                    wire: Scripted(wire.clone()),
                    socket: None,
                    gate,
                }),
            )
            .unwrap();
            (wire, client)
        }

        fn send(client: &mut Client) {
            client
                .prepare_message(
                    Message {
                        peer: client.peer(),
                        token: &[0x71; 8],
                        code: 4,
                        confirmable: false,
                        options: &[(11, b"absent".to_vec())],
                        payload: &[],
                    },
                    RequestSize::Transmit,
                    TagInsertion::Template,
                )
                .unwrap()
                .send()
                .unwrap();
        }

        /// Opens DTLS to a server on the same thread that presents a certificate.
        fn open_dtls(gate: Gate) {
            struct Server(*mut coap_context_t);
            impl Drop for Server {
                fn drop(&mut self) {
                    unsafe { coap_free_context(self.0) }
                }
            }
            ensure_coap_started();
            let certificate = include_bytes!("../resources/test-keys/server/server.crt.pem");
            let key = include_bytes!("../resources/test-keys/server/server.key.pem");
            let reservation = UdpSocket::bind("127.0.0.1:0").unwrap();
            let peer = reservation.local_addr().unwrap();
            drop(reservation);
            let server = Server(unsafe { coap_new_context(ptr::null()) });
            assert!(!server.0.is_null());
            unsafe {
                let mut pki: coap_dtls_pki_t = std::mem::zeroed();
                pki.version = COAP_DTLS_PKI_SETUP_VERSION as u8;
                pki.pki_key.key_type = coap_pki_key_t_COAP_PKI_KEY_PEM_BUF;
                pki.pki_key.key.pem_buf = coap_pki_key_pem_buf_t {
                    ca_cert: ptr::null(),
                    ca_cert_len: 0,
                    public_cert: certificate.as_ptr(),
                    public_cert_len: certificate.len(),
                    private_key: key.as_ptr(),
                    private_key_len: key.len(),
                };
                assert_eq!(coap_context_set_pki(server.0, &pki), 1);
                assert!(!coap_new_endpoint(
                    server.0,
                    CoapAddress::from(peer).as_raw_address(),
                    coap_proto_t_COAP_PROTO_DTLS
                )
                .is_null());
            }
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let mut client = Client::new(
                peer,
                false,
                Security::Certificate {
                    chain: vec![].into(),
                    key: vec![].into(),
                    sni: "localhost".into(),
                },
                None,
                LIMITS,
                Box::new(Waiting {
                    wire: Scripted(Rc::default()),
                    socket: Some(socket),
                    gate: Some(gate),
                }),
            )
            .unwrap();
            let deadline = std::time::Instant::now() + 3 * HANG;
            while !client.ready() {
                assert!(std::time::Instant::now() < deadline, "DTLS handshake did not complete");
                assert!(unsafe { coap_io_process(server.0, 1) } >= 0);
                client.poll().unwrap();
            }
        }

        fn reach(gate: Gate) {
            match gate.at {
                At::Verify => open_dtls(gate),
                At::Reserve | At::Write => {
                    let (wire, mut client) = protected(1, 2, Some(gate));
                    send(&mut client);
                    assert_eq!(wire.borrow().written.len(), 1);
                },
                At::Replay => {
                    let (peer_wire, mut peer) = protected(2, 1, None);
                    send(&mut peer);
                    let (wire, mut client) = protected(1, 2, Some(gate));
                    wire.borrow_mut()
                        .inbox
                        .push_back(peer_wire.borrow_mut().written.pop().unwrap());
                    client.poll().unwrap();
                    assert_eq!(wire.borrow().written.len(), 1, "the protected answer");
                },
            }
        }

        fn exchange() {
            let (wire, mut client) = scripted_client();
            client
                .request(&[0x71], 1, true, &[], vec![], RequestSize::Transmit)
                .unwrap();
            let sent = wire.borrow().written.last().unwrap().clone();
            wire.borrow_mut().inbox.push_back(answer(&sent, &[], b"x"));
            client.poll().unwrap();
            assert!(wire
                .borrow()
                .events
                .iter()
                .any(|event| matches!(event, Event::Response { code: 69, .. })));
        }

        #[test]
        fn a_waiting_callback_leaves_other_clients_running() {
            let mut stalled = Vec::new();
            for at in [At::Verify, At::Reserve, At::Replay, At::Write] {
                let (entered, reached) = channel();
                let (hold, release) = channel();
                let waiting = thread::spawn(move || reach(Gate { at, entered, release }));
                reached.recv_timeout(HANG).expect("the callback was not called");
                let (finished, done) = channel();
                let other = thread::spawn(move || {
                    exchange();
                    finished.send(()).unwrap();
                });
                if done.recv_timeout(HANG).is_err() {
                    stalled.push(at);
                }
                drop(hold);
                waiting.join().unwrap();
                other.join().unwrap();
            }
            assert!(stalled.is_empty(), "{stalled:?} held every other client");
        }
    }
}
