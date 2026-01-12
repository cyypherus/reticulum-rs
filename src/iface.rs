pub mod hdlc;

pub mod kaonic;
pub mod tcp_client;
pub mod tcp_server;
pub mod udp;

use std::sync::Arc;
use std::sync::Mutex;
use tokio::sync::Mutex as TokioMutex;

use tokio::sync::mpsc;
use tokio::task;
use tokio_util::sync::CancellationToken;

use crate::hash::AddressHash;
use crate::hash::Hash;
use crate::packet::Packet;

pub type InterfaceTxSender = mpsc::Sender<TxMessage>;
pub type InterfaceTxReceiver = mpsc::Receiver<TxMessage>;

pub type InterfaceRxSender = mpsc::Sender<RxMessage>;
pub type InterfaceRxReceiver = mpsc::Receiver<RxMessage>;

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum TxMessageType {
    Broadcast(Option<AddressHash>),
    Direct(AddressHash),
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub struct TxMessage {
    pub tx_type: TxMessageType,
    pub packet: Packet,
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub struct RxMessage {
    pub address: AddressHash, // Address of source interface
    pub packet: Packet,       // Received packet
}

pub struct InterfaceChannel {
    pub address: AddressHash,
    pub rx_channel: InterfaceRxSender,
    pub tx_channel: InterfaceTxReceiver,
    pub stop: CancellationToken,
}

impl InterfaceChannel {
    pub fn make_rx_channel(cap: usize) -> (InterfaceRxSender, InterfaceRxReceiver) {
        mpsc::channel(cap)
    }

    pub fn make_tx_channel(cap: usize) -> (InterfaceTxSender, InterfaceTxReceiver) {
        mpsc::channel(cap)
    }

    pub fn new(
        rx_channel: InterfaceRxSender,
        tx_channel: InterfaceTxReceiver,
        address: AddressHash,
        stop: CancellationToken,
    ) -> Self {
        Self {
            address,
            rx_channel,
            tx_channel,
            stop,
        }
    }

    pub fn address(&self) -> &AddressHash {
        &self.address
    }

    pub fn split(self) -> (InterfaceRxSender, InterfaceTxReceiver) {
        (self.rx_channel, self.tx_channel)
    }
}

pub trait Interface {
    fn mtu() -> usize;
}

struct LocalInterface {
    address: AddressHash,
    name: String,
    tx_send: InterfaceTxSender,
    stop: CancellationToken,
}

pub struct UnregisteredInterface {
    pub address: AddressHash,
    name: String,
    tx_send: InterfaceTxSender,
    stop: CancellationToken,
}

#[derive(Debug, Clone)]
pub struct InterfaceInfo {
    pub address: AddressHash,
    pub name: String,
    pub connected: bool,
}

pub struct InterfaceContext<T: Interface> {
    pub inner: Arc<Mutex<T>>,
    pub channel: InterfaceChannel,
    pub cancel: CancellationToken,
}

pub struct InterfaceManager {
    counter: usize,
    rx_recv: Option<InterfaceRxReceiver>,
    rx_send: InterfaceRxSender,
    cancel: CancellationToken,
    ifaces: Vec<LocalInterface>,
}

impl InterfaceManager {
    pub fn new(rx_cap: usize) -> Self {
        let (rx_send, rx_recv) = InterfaceChannel::make_rx_channel(rx_cap);

        Self {
            counter: 0,
            rx_recv: Some(rx_recv),
            rx_send,
            cancel: CancellationToken::new(),
            ifaces: Vec::new(),
        }
    }

    pub fn new_channel(
        &mut self,
        tx_cap: usize,
        name: String,
    ) -> (InterfaceChannel, UnregisteredInterface) {
        self.counter += 1;

        let counter_bytes = self.counter.to_le_bytes();
        let address = AddressHash::new_from_hash(&Hash::new_from_slice(&counter_bytes[..]));

        let (tx_send, tx_recv) = InterfaceChannel::make_tx_channel(tx_cap);

        log::debug!("iface: create channel {}", address);

        let stop = CancellationToken::new();

        let channel = InterfaceChannel {
            rx_channel: self.rx_send.clone(),
            tx_channel: tx_recv,
            address,
            stop: stop.clone(),
        };

        let unreg = UnregisteredInterface {
            address,
            name,
            tx_send,
            stop,
        };

        (channel, unreg)
    }

    pub fn register(&mut self, unreg: UnregisteredInterface) {
        log::debug!("iface: register {}", unreg.address);
        self.ifaces.push(LocalInterface {
            address: unreg.address,
            name: unreg.name,
            tx_send: unreg.tx_send,
            stop: unreg.stop,
        });
    }

    pub fn interfaces(&self) -> impl Iterator<Item = InterfaceInfo> + '_ {
        self.ifaces.iter().map(|i| InterfaceInfo {
            address: i.address,
            name: i.name.clone(),
            connected: !i.stop.is_cancelled(),
        })
    }

    pub fn new_context<T: Interface>(
        &mut self,
        inner: T,
        name: String,
    ) -> (InterfaceContext<T>, UnregisteredInterface) {
        let (channel, unreg) = self.new_channel(1, name);

        let inner = Arc::new(Mutex::new(inner));

        let context = InterfaceContext::<T> {
            inner: inner.clone(),
            channel,
            cancel: self.cancel.clone(),
        };

        (context, unreg)
    }

    pub fn spawn<T: Interface, F, R>(
        &mut self,
        inner: T,
        name: String,
        iface_manager: Arc<TokioMutex<InterfaceManager>>,
        worker: F,
    ) -> AddressHash
    where
        F: FnOnce(
            InterfaceContext<T>,
            Arc<TokioMutex<InterfaceManager>>,
            UnregisteredInterface,
        ) -> R,
        R: std::future::Future<Output = ()> + Send + 'static,
        R::Output: Send + 'static,
    {
        let (context, unreg) = self.new_context(inner, name);
        let address = context.channel.address().clone();

        task::spawn(worker(context, iface_manager, unreg));

        address
    }

    pub fn take_receiver(&mut self) -> InterfaceRxReceiver {
        self.rx_recv.take().expect("receiver already taken")
    }

    pub fn cleanup(&mut self) {
        self.ifaces.retain(|iface| !iface.stop.is_cancelled());
    }

    pub async fn send(&self, message: TxMessage) {
        let mut sent_count = 0;
        log::trace!(
            "iface_mgr: send() called, ifaces.len()={}",
            self.ifaces.len()
        );
        for iface in &self.ifaces {
            let should_send = match message.tx_type {
                TxMessageType::Broadcast(address) => {
                    let mut should_send = true;
                    if let Some(address) = address {
                        should_send = address != iface.address;
                    }

                    should_send
                }
                TxMessageType::Direct(address) => address == iface.address,
            };

            let is_cancelled = iface.stop.is_cancelled();
            log::trace!(
                "iface_mgr: iface {} should_send={} cancelled={}",
                iface.address,
                should_send,
                is_cancelled
            );

            if should_send && !is_cancelled {
                log::trace!(
                    "iface_mgr: sending {:?} to iface {}",
                    message.packet.header.packet_type,
                    iface.address
                );
                let _ = iface.tx_send.send(message.clone()).await;
                sent_count += 1;
            }
        }
        log::debug!(
            "iface_mgr: sent {:?} to {}/{} interfaces",
            message.packet.header.packet_type,
            sent_count,
            self.ifaces.len()
        );
    }
}

impl Drop for InterfaceManager {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
