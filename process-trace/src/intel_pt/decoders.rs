use std::{cell::RefCell, collections::VecDeque, rc::Rc};

use fallible_iterator::FallibleIterator;
use libipt::{
    block::Block,
    enc_dec_builder::EncoderDecoderBuilder,
    error::{PtError, PtErrorCode},
    event::{Event, EventType},
    image::Image,
    insn::Class,
    packet::Packet,
    status::Status,
};
use pt_fuser::trace::{SymbolInfo, metrics::Metrics};
use tracing::{error, warn};

use crate::intel_pt::{ImageProvider, TraceMetadata, TscConversion};

const DIRECT_CALL_OPCODE: u8 = 0xe8;
const INDIRECT_CALL_OPCODE: u8 = 0xff;

const DIRECT_JUMP_OPCODES: [u8; 2] = [0xe9, 0xeb];
const INDIRECT_JUMP_OPCODE: u8 = 0xff;

#[derive(Debug, Clone, Copy)]
enum DecoderState {
    Finished,
    ReadEvent {
        continue_resync: bool,
        read_psb_timestamp: bool,
    },
    ReadBlock,
    Resync,
    SyncForward,
}

/// Explains why control flow changed between two basic blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowChangeReason {
    Unknown,
    Other,
    DirectCall,
    /// call instruction with a target from register or memory
    IndirectCall,
    Return,
    CondJump,
    UncondDirectJump,
    /// jump instruction with a target from register or memory
    UncondIndirectJump,
    Far,
}

impl FlowChangeReason {
    pub fn is_call(&self) -> bool {
        self == &FlowChangeReason::DirectCall || self == &FlowChangeReason::IndirectCall
    }

    pub fn is_return(&self) -> bool {
        self == &FlowChangeReason::Return
    }

    fn from_class(class: Class, block: Block, image_provider: &mut impl ImageProvider) -> Self {
        match class {
            Class::Call => {
                let mut insn_buf = [0u8; 15];
                let Ok(insn_len) = image_provider.read_chunk(&mut insn_buf, block.end_ip()) else {
                    // fallback to direct calls, which are more common
                    return Self::DirectCall;
                };

                let insn_bytes = &insn_buf[..insn_len];
                for byte in insn_bytes {
                    if *byte == INDIRECT_CALL_OPCODE {
                        return Self::IndirectCall;
                    } else if *byte == DIRECT_CALL_OPCODE {
                        break;
                    }
                }
                Self::DirectCall
            }
            Class::CondJump => Self::CondJump,
            Class::Unknown => Self::Unknown,
            Class::FarCall | Class::FarJump | Class::FarReturn => Self::Far,
            Class::Jump => {
                let mut insn_buf = [0u8; 15];
                let Ok(insn_len) = image_provider.read_chunk(&mut insn_buf, block.end_ip()) else {
                    // fallback to direct jumps, which are more common
                    return Self::UncondDirectJump;
                };

                let insn_bytes = &insn_buf[..insn_len];
                for byte in insn_bytes {
                    if *byte == INDIRECT_JUMP_OPCODE {
                        return Self::UncondIndirectJump;
                    } else if *byte == DIRECT_JUMP_OPCODES[0] || *byte == DIRECT_JUMP_OPCODES[1] {
                        break;
                    }
                }
                Self::UncondDirectJump
            }
            Class::Other => Self::Other,
            Class::Ptwrite => Self::Other,
            Class::Return => Self::Return,
        }
    }
}

/// Higher level events synthesized inspired by Linux perf's `dlfilter` interface.
pub enum SynthEvent {
    /// Control flowed into a new basic block.
    NewBlock {
        block: Block,
        block_sym: Option<SymbolInfo>,
        // why the control flowed into this new block
        branch_reason: FlowChangeReason,
        when: Metrics,
    },
    Event {
        event: Event,
        when: Metrics,
    },
    TracingDisabled {
        when: Metrics,
    },
    TracingEnabled {
        when: Metrics,
    },
    ResyncedToPSB,
}

impl SynthEvent {
    pub fn when(&self) -> Option<&Metrics> {
        match self {
            SynthEvent::NewBlock { when, .. } => Some(when),
            SynthEvent::Event { when, .. } => Some(when),
            SynthEvent::TracingDisabled { when } => Some(when),
            SynthEvent::TracingEnabled { when } => Some(when),
            SynthEvent::ResyncedToPSB => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlPacket {
    // TNT packets can have multiple bits set that produce multiple blocks
    Tnt {
        offset: u64,
        uses: u8,
    },
    /// packet whose IP starts a new block: TIP, TIP.PGE, or a FUP that resumes tracing
    Ip {
        offset: u64,
    },
    /// marks where an OVF occurred
    Ovf {
        offset: u64,
    },
}

impl ControlPacket {
    fn offset(&self) -> u64 {
        match self {
            ControlPacket::Tnt { offset, .. }
            | ControlPacket::Ip { offset }
            | ControlPacket::Ovf { offset } => *offset,
        }
    }
}

/// Wraps the Intel PT block decoder and synthesizes higher level events.
pub struct BlockSynthesizer<'a, 'b: 'a, 'c, I: ImageProvider> {
    blk_decoder: libipt::block::BlockDecoder<'a, 'c>,
    // control_packets is responsible for making sure the buffer outlives our blk_decoder
    control_packets: ControlPacketIterator<'b>,
    prev_control_packet: ControlPacket,
    image: Rc<RefCell<I>>,
    tsc_conversion: TscConversion,
    pending_synth_event: Option<SynthEvent>,
    cur_metrics: Metrics,
    last_branch_reason: FlowChangeReason,
    decoder_state: DecoderState,
}

impl<'a, 'b: 'a, 'c, I: ImageProvider + 'a + 'c> BlockSynthesizer<'a, 'b, 'c, I> {
    pub fn new(
        buffer: &'b mut [u8],
        decoder_image: &'a mut Image<'c>,
        image_provider: I,
        metadata: &TraceMetadata,
    ) -> Result<Self, PtError> {
        let builder = EncoderDecoderBuilder::<libipt::block::BlockDecoder>::new()
            .cpu(metadata.cpu_info)
            .freq(metadata.frequency_info);
        let builder = unsafe { builder.buffer_from_raw(buffer.as_mut_ptr(), buffer.len()) };

        let builder = builder
            .set_end_on_call(true)
            .set_enable_tick_events(true)
            .set_end_on_jump(true)
            .set_keep_tcal_on_ovf(true)
            .set_enable_iflags_events(false);

        let mut decoder = builder.build()?;

        let image_provider_cell = Rc::new(RefCell::new(image_provider));

        let image_provider_clone = image_provider_cell.clone();
        decoder_image.set_callback(Some(
            move |buf: &mut [u8], vaddr, _| match image_provider_clone
                .borrow_mut()
                .read_chunk(buf, vaddr)
            {
                Ok(bytes) => bytes as i32,
                Err(err) => {
                    warn!("Error reading memory chunk: {}", err);
                    -(PtErrorCode::Nomap as i32)
                }
            },
        ));
        decoder.set_image(Some(decoder_image))?;

        let control_packets = ControlPacketIterator::new(buffer, metadata)?;

        Ok(Self {
            blk_decoder: decoder,
            control_packets,
            prev_control_packet: ControlPacket::Ip { offset: 0 },
            image: image_provider_cell,
            tsc_conversion: metadata.tsc_info,
            pending_synth_event: None,
            cur_metrics: Metrics::constant(0),
            last_branch_reason: FlowChangeReason::Unknown,
            decoder_state: DecoderState::SyncForward,
        })
    }
}

impl<I: ImageProvider> BlockSynthesizer<'_, '_, '_, I> {
    /// Get the byte offset of the control flow update packet that produced the last basic block.
    /// This is only updated at each block event (not other SynthEvents).
    /// It may not be entirely accurate but is usually quite close.
    #[inline]
    pub fn offset(&self) -> u64 {
        self.prev_control_packet.offset()
    }

    fn update_state(&mut self, status: Status, read_psb_events: bool) {
        if status.eos() {
            self.decoder_state = DecoderState::Finished;
        } else if status.event_pending() {
            self.decoder_state = DecoderState::ReadEvent {
                continue_resync: false,
                read_psb_timestamp: read_psb_events,
            };
        } else {
            self.decoder_state = DecoderState::ReadBlock;
        }
    }

    fn update_time(&mut self, tsc: u64) {
        if tsc >= self.cur_metrics.cycles {
            self.cur_metrics.cycles = tsc;
            self.cur_metrics.ts = self.tsc_conversion.convert(tsc);
        } else {
            warn!(
                "TSC went backwards! From {} to {}",
                self.cur_metrics.cycles, tsc
            );
        }
    }

    fn preprocess_event(&mut self, event: &Event, when: &Metrics) {
        match event.event_type() {
            EventType::AsnycDisabled(_) | EventType::Disabled(_) => {
                self.pending_synth_event = Some(SynthEvent::TracingDisabled { when: *when });
            }
            EventType::Enabled(_) => {
                self.pending_synth_event = Some(SynthEvent::TracingEnabled { when: *when });
            }
            _ => {}
        }

        match event.event_type() {
            EventType::AsyncBranch(_) | EventType::AsyncPaging(_) => {
                // these events indicate out-of-the-ordinary control flow (e.g., trap to kernel)
                self.last_branch_reason = FlowChangeReason::Unknown;
            }
            EventType::Enabled(_) => {
                // after tracing is re-enabled, we could be anywhere in the program and
                // don't know how we got there
                self.last_branch_reason = FlowChangeReason::Unknown;
            }
            EventType::Overflow(_) => {
                // after the overflow is cleared, we could be arbitrarily further into the program
                self.last_branch_reason = FlowChangeReason::Unknown;
                // blk_decoder might have just processed Overflow packet, ensure packet decoder has gotten it
                self.control_packets
                    .extract_control_packets(self.blk_decoder.offset().unwrap(), false);
                self.control_packets.overflow();
            }
            _ => {}
        }
    }

    /// Call this function every time control flows from one block to another.
    /// Processes packets from control_packets to re-construct the actual offset
    /// in the trace used to produce the block.
    fn find_actual_offset(&mut self, cof_reason: FlowChangeReason) {
        match cof_reason {
            FlowChangeReason::DirectCall | FlowChangeReason::UncondDirectJump => {
                // producing this block did not require a control flow packet
                // so decoder shouldn't have changed at all
            }
            FlowChangeReason::Other => {
                // typically happens because PSB causes basic block to be split in two
                // without any actual flow change between them
            }
            FlowChangeReason::CondJump => {
                if let ControlPacket::Tnt { uses, .. } = &mut self.prev_control_packet
                    && *uses > 0
                {
                    // use in-progress TNT packet
                    *uses -= 1;
                } else if let Some(ControlPacket::Tnt { offset, uses }) =
                    self.control_packets.pop_until(true)
                {
                    // search for the next TNT packet
                    // helps to recover when block and packet decoder are out-of-sync
                    self.prev_control_packet = ControlPacket::Tnt {
                        offset,
                        uses: uses - 1,
                    };
                } else {
                    warn!("Block Synth's packet decoder - couldn't find a TNT packet!");
                }
            }
            FlowChangeReason::Return => {
                // return compression means return can be folded into a TNT packet
                // or a return can be a TIP packet
                if let ControlPacket::Tnt { uses, .. } = &mut self.prev_control_packet
                    && *uses > 0
                {
                    *uses -= 1;
                } else if let Some(next_pkt) = self.control_packets.pop_any() {
                    self.prev_control_packet = next_pkt;
                    if let ControlPacket::Tnt { uses, .. } = &mut self.prev_control_packet {
                        *uses -= 1;
                    }
                } else {
                    warn!("Block Synth's packet decoder - couldn't find a next packet for return!");
                }
            }
            FlowChangeReason::IndirectCall
            | FlowChangeReason::UncondIndirectJump
            | FlowChangeReason::Far => {
                // search for TIP packet
                // for deferred TIPs, we can look past a single TNT packet at the head of the queue
                // if using a deferred TIP while a TNT is active, keep using the TNT thereafter
                let next_pkt = self.control_packets.pull_tip();
                if let Some(next_pkt @ ControlPacket::Ip { offset: tip_offset }) = next_pkt {
                    if let ControlPacket::Tnt { uses, .. } = self.prev_control_packet
                        && uses > 0
                    {
                        // use the TIP's offset so the offset monotonically increases
                        self.control_packets.restore_tnt(tip_offset, uses);
                    }
                    self.prev_control_packet = next_pkt;
                } else {
                    warn!(
                        "Block Synth's packet decoder - couldn't find a TIP packet for indirect call/jump!"
                    );
                }
            }
            FlowChangeReason::Unknown => {
                // probably got here after a trace disable, PSB resync, or overflow
                if let Some(next_pkt) = self.control_packets.pop_until(false) {
                    self.prev_control_packet = next_pkt;
                } else {
                    warn!(
                        "Block Synth's packet decoder - couldn't find a TIP packet for unknown flow change!"
                    );
                }
            }
        }
    }
}

impl<I: ImageProvider> FallibleIterator for BlockSynthesizer<'_, '_, '_, I> {
    type Item = SynthEvent;
    type Error = PtError;

    fn next(&mut self) -> Result<Option<Self::Item>, Self::Error> {
        loop {
            if let Some(event) = self.pending_synth_event.take() {
                if let Some(when) = event.when() {
                    self.cur_metrics = *when;
                }
                return Ok(Some(event));
            }

            match self.decoder_state {
                DecoderState::Finished => {
                    return Ok(None);
                }
                DecoderState::Resync => {
                    self.last_branch_reason = FlowChangeReason::Unknown;
                    match self.blk_decoder.resync() {
                        Ok(new_status) => {
                            self.update_state(new_status, false);
                            if let Ok((tsc, _, _)) = self.blk_decoder.time() {
                                self.update_time(tsc);
                            }
                            self.control_packets
                                .extract_control_packets(self.blk_decoder.offset().unwrap(), true);
                            // resync() returns ip_suppressed to indicate it resync-ed in an
                            // area where tracing was disabled
                            if new_status.ip_supressed() {
                                return Ok(Some(SynthEvent::TracingDisabled {
                                    when: self.cur_metrics,
                                }));
                            }
                        }
                        Err(err) => match err.code() {
                            PtErrorCode::EventIgnored => {
                                self.decoder_state = DecoderState::ReadEvent {
                                    continue_resync: true,
                                    read_psb_timestamp: false,
                                };
                            }
                            PtErrorCode::Eos => {
                                self.decoder_state = DecoderState::Finished;
                            }
                            _ => {
                                error!("Unexpected error when resyncing: {:?}", err);
                                self.decoder_state = DecoderState::Finished;
                                return Err(err);
                            }
                        },
                    }
                }
                DecoderState::SyncForward => {
                    self.last_branch_reason = FlowChangeReason::Unknown;
                    // only fails if a bad packet is encountered, which is unrecoverable
                    let new_status = self.blk_decoder.sync_forward()?;
                    self.update_state(new_status, true);

                    // offset() is already past the PSB, so use the sync point itself
                    let psb_offset = self.blk_decoder.sync_offset().unwrap();
                    self.control_packets.sync_to_psb(psb_offset)?;
                    self.control_packets
                        .extract_control_packets(self.blk_decoder.offset().unwrap(), false);

                    return Ok(Some(SynthEvent::ResyncedToPSB));
                }
                DecoderState::ReadEvent {
                    continue_resync,
                    read_psb_timestamp,
                } => {
                    match self.blk_decoder.event() {
                        Ok((event, status)) => {
                            self.update_state(status, read_psb_timestamp);
                            // status_update() is true when the event is produced by a PSB packet
                            // don't update time because PSB packets are typically delivered out-of-order
                            // but if we just did SyncForward, then we need the PSB to resync the timestamp
                            // also, Tick event doesn't seem to fire on Ovf/FUP packet, so always
                            // update time on overflows
                            if (matches!(event.event_type(), EventType::Tick(_))
                                || matches!(event.event_type(), EventType::Overflow(_))
                                || read_psb_timestamp)
                                && let Some(tsc) = event.tsc()
                            {
                                self.update_time(tsc);
                            }

                            if !matches!(self.decoder_state, DecoderState::Finished) {
                                if continue_resync {
                                    self.decoder_state = DecoderState::Resync;
                                }
                                if !event.status_update() {
                                    let when = if let Some(tsc) = event.tsc()
                                        && tsc >= self.cur_metrics.cycles
                                    {
                                        Metrics {
                                            cycles: tsc,
                                            ts: self.tsc_conversion.convert(tsc),
                                            insn_count: self.cur_metrics.insn_count,
                                        }
                                    } else {
                                        self.cur_metrics
                                    };
                                    self.preprocess_event(&event, &when);
                                    return Ok(Some(SynthEvent::Event { event, when }));
                                }
                            }
                        }
                        Err(err) => {
                            if matches!(err.code(), PtErrorCode::BadQuery) {
                                // shouldn't happen since we know an event is pending
                                self.decoder_state = DecoderState::ReadBlock;
                            } else {
                                // other errors shouldn't be possible unless something
                                // very wrong happened
                                error!("Unexpected error when decoding event: {:?}", err);
                                self.decoder_state = DecoderState::Finished;
                                return Err(err);
                            }
                        }
                    }
                }
                DecoderState::ReadBlock => {
                    match self.blk_decoder.decode_next() {
                        Ok((block, status)) => {
                            self.update_state(status, false);
                            self.cur_metrics.insn_count += block.ninsn() as u64;

                            self.control_packets
                                .extract_control_packets(self.blk_decoder.offset().unwrap(), false);
                            self.find_actual_offset(self.last_branch_reason);

                            let block_sym = self.image.borrow_mut().resolve_symbol(block.ip()).ok();
                            let last_branch_reason = self.last_branch_reason;
                            self.last_branch_reason = FlowChangeReason::from_class(
                                block.class(),
                                block,
                                &mut *self.image.borrow_mut(),
                            );
                            return Ok(Some(SynthEvent::NewBlock {
                                block,
                                block_sym,
                                branch_reason: last_branch_reason,
                                when: self.cur_metrics,
                            }));
                        }
                        Err(err) => {
                            match err.code() {
                                PtErrorCode::BadContext
                                | PtErrorCode::BadOpc
                                | PtErrorCode::BadPacket => {
                                    error!(
                                        "Unrecoverable decoder error, trace data is likely corrupted! {:?}",
                                        err
                                    );
                                    // these indicate the data stream is corrupted
                                    self.decoder_state = DecoderState::Finished;
                                    return Err(err);
                                }
                                PtErrorCode::Nosync | PtErrorCode::RetstackEmpty => {
                                    error!(
                                        "Recoverable decoder error, but must sync to PSB! {:?}",
                                        err
                                    );
                                    self.decoder_state = DecoderState::SyncForward;
                                }
                                PtErrorCode::Eos => {
                                    self.decoder_state = DecoderState::Finished;
                                }
                                PtErrorCode::Nomap
                                | PtErrorCode::BadInsn
                                | PtErrorCode::BadImage
                                | PtErrorCode::BadRetcomp
                                | PtErrorCode::BadQuery => {
                                    warn!("Recoverable decoder error! {:?}", err);
                                    // these errors likely indicate that the memory image is outdated or incomplete
                                    // trace data should be recoverable, so we can just resync at the next known IP
                                    self.decoder_state = DecoderState::Resync;
                                }
                                _ => {
                                    // these other errors shouldn't be possible?
                                    error!("Unexpected error when decoding block: {:?}", err);
                                    self.decoder_state = DecoderState::Finished;
                                    return Err(err);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

struct ControlPacketIterator<'a> {
    decoder: PacketIterator<'a>,
    buffered_packets: VecDeque<ControlPacket>,
    // set after an OVF or after syncing to a PSB, where the next FUP gives the IP that
    // decoding resumes at, so it produces a block
    // all other FUPs only report the IP of an event (interrupt, TSX, PTWRITE, PSB+ status, ...)
    resume_at_fup: bool,
}

impl<'a> ControlPacketIterator<'a> {
    fn new(buffer: &'a mut [u8], metadata: &TraceMetadata) -> Result<Self, PtError> {
        Ok(Self {
            decoder: PacketIterator::new(buffer, metadata)?,
            buffered_packets: VecDeque::new(),
            resume_at_fup: false,
        })
    }

    /// Restart packet decoding at the PSB located at `psb_offset`.
    fn sync_to_psb(&mut self, psb_offset: u64) -> Result<(), PtError> {
        self.buffered_packets.clear();
        self.resume_at_fup = true;
        self.decoder.set_offset(psb_offset)
    }

    /// Called when the block decoder reports an overflow. libipt reports overflows in order,
    /// so every packet before the OVF belongs to a block that was already decoded.
    fn overflow(&mut self) {
        if let Some(ovf_idx) = self
            .buffered_packets
            .iter()
            .position(|pkt| matches!(pkt, ControlPacket::Ovf { .. }))
        {
            self.buffered_packets.drain(..=ovf_idx);
        }
    }

    /// Pop the next TIP or TNT packet, dropping any packets before it. Never looks past an OVF.
    /// If `find_tnt` is false, it will look for a TIP packet.
    fn pop_until(&mut self, find_tnt: bool) -> Option<ControlPacket> {
        let tnt_idx = self
            .buffered_packets
            .iter()
            .take_while(|pkt| !matches!(pkt, ControlPacket::Ovf { .. }))
            .position(|pkt| {
                if find_tnt {
                    matches!(pkt, ControlPacket::Tnt { .. })
                } else {
                    matches!(pkt, ControlPacket::Ip { .. })
                }
            })?;
        self.buffered_packets.drain(..tnt_idx);
        self.buffered_packets.pop_front()
    }

    /// Pops the next TIP if it is in the first or second position of the queue. Never looks past an OVF.
    fn pull_tip(&mut self) -> Option<ControlPacket> {
        // for deferred TIPs, we can look past a single TNT packet at the head of the queue
        let tip_idx = match (self.buffered_packets.front(), self.buffered_packets.get(1)) {
            (Some(ControlPacket::Ip { .. }), _) => 0,
            (Some(ControlPacket::Tnt { .. }), Some(ControlPacket::Ip { .. })) => 1,
            _ => return None,
        };
        self.buffered_packets.remove(tip_idx)
    }

    /// Pops any available packet from the buffer. Never looks past an OVF.
    fn pop_any(&mut self) -> Option<ControlPacket> {
        if let Some(first) = self.buffered_packets.front()
            && !matches!(first, ControlPacket::Ovf { .. })
        {
            return self.buffered_packets.pop_front();
        }
        None
    }

    fn restore_tnt(&mut self, offset: u64, uses_left: u8) {
        self.buffered_packets.insert(
            0,
            ControlPacket::Tnt {
                offset,
                uses: uses_left,
            },
        );
    }

    fn extract_control_packets(&mut self, target_offset: u64, resynced: bool) {
        let mut new_pkt_buf = VecDeque::new();
        while self.decoder.offset().unwrap() < target_offset
            && let Some(pkt) = self
                .decoder
                .next()
                .expect("Failed to parse packets from trace")
        {
            let cur_offset = self.decoder.offset().unwrap();
            let control_pkt = match pkt {
                Packet::Tnt8(tnt) => ControlPacket::Tnt {
                    offset: cur_offset,
                    uses: tnt.bitsize(),
                },
                Packet::Tnt64(tnt) => ControlPacket::Tnt {
                    offset: cur_offset,
                    uses: tnt.bitsize(),
                },
                // TIP.PGD produces no block: the next block comes from a TIP.PGE
                // FUP + TIP (e.g., interrupt) produces a single block from the TIP
                Packet::Tip(_) | Packet::TipPge(_) => ControlPacket::Ip { offset: cur_offset },
                Packet::Fup(_) if self.resume_at_fup => ControlPacket::Ip { offset: cur_offset },
                Packet::Ovf(_) => ControlPacket::Ovf { offset: cur_offset },
                Packet::Psbend(_) => {
                    // PSB+ without a FUP means tracing is disabled, resume at a TIP.PGE instead
                    self.resume_at_fup = false;
                    continue;
                }
                _ => continue,
            };
            self.resume_at_fup = matches!(control_pkt, ControlPacket::Ovf { .. });
            new_pkt_buf.push_back(control_pkt);
        }

        if resynced {
            // resync searches for next TIP with full IP
            // toss away all packets before that TIP
            let tip_idx = new_pkt_buf
                .iter()
                .rposition(|pkt| !matches!(pkt, ControlPacket::Tnt { .. }));
            if let Some(tip_idx) = tip_idx {
                new_pkt_buf.drain(..tip_idx);
            } else {
                new_pkt_buf.clear();
            }
            self.buffered_packets = new_pkt_buf;
        } else if !new_pkt_buf.is_empty() {
            // it seems like the block decoder only consumes new packets if there are few or no packets in the buffer
            // if we ever have more than 4 packets in our buffer, assume we are out-of-sync with the block decoder
            // and start over again
            // ideally, this should never happen
            if self.buffered_packets.len() <= 4 {
                self.buffered_packets.extend(new_pkt_buf);
            } else {
                for pkt in &self.buffered_packets {
                    warn!(
                        "Block Synth's packet decoder - unprocessed control packet {:x?}",
                        pkt
                    );
                }
                self.buffered_packets = new_pkt_buf;
            }
        }
    }
}

pub struct PacketIterator<'a> {
    decoder: libipt::packet::PacketDecoder<()>,
    _buffer: &'a [u8],
}

impl<'a> PacketIterator<'a> {
    pub fn new(buffer: &'a mut [u8], metadata: &TraceMetadata) -> Result<Self, PtError> {
        let builder: EncoderDecoderBuilder<libipt::packet::PacketDecoder<()>> =
            EncoderDecoderBuilder::<libipt::packet::PacketDecoder<()>>::new()
                .cpu(metadata.cpu_info)
                .freq(metadata.frequency_info);
        let builder = unsafe { builder.buffer_from_raw(buffer.as_mut_ptr(), buffer.len()) };
        let decoder = builder.build()?;
        Ok(Self {
            decoder,
            _buffer: buffer,
        })
    }

    #[inline]
    pub fn offset(&self) -> Option<u64> {
        self.decoder.offset().ok()
    }

    #[inline]
    pub fn set_offset(&mut self, offset: u64) -> Result<(), PtError> {
        self.decoder.sync_set(offset)
    }
}

impl<'a> FallibleIterator for PacketIterator<'a> {
    type Item = Packet<()>;
    type Error = PtError;

    fn next(&mut self) -> Result<Option<Self::Item>, Self::Error> {
        match self.decoder.decode_next() {
            Ok(packet) => Ok(Some(packet)),
            Err(err) => match err.code() {
                PtErrorCode::Eos => Ok(None),
                _ => Err(err),
            },
        }
    }
}
