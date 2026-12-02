use std::{cell::RefCell, rc::Rc};

use fallible_iterator::FallibleIterator;
use libipt::{
    block::Block,
    enc_dec_builder::EncoderDecoderBuilder,
    error::{PtError, PtErrorCode},
    event::{Event, EventType},
    image::Image,
    insn::Class,
    status::Status,
};
use pt_fuser::trace::{SymbolInfo, metrics::Metrics};
use tracing::{error, warn};

use crate::intel_pt::{ImageProvider, TraceMetadata, TscConversion};

enum DecoderState {
    Finished,
    ReadEvent { continue_resync: bool },
    ReadBlock,
    Resync,
    SyncForward,
}

/// Higher level events synthesized inspired by Linux perf's `dlfilter` interface.
pub enum SynthEvent {
    /// Control flowed into a new basic block.
    NewBlock {
        block: Block,
        block_sym: Option<SymbolInfo>,
        // why the control flowed into this new block
        branch_reason: Class,
    },
    Event(Event),
    TracingDisabled,
    TracingEnabled,
    ResyncedToPSB,
}

/// Wraps the Intel PT block decoder and synthesizes higher level events.
pub struct BlockSynthesizer<'a, 'b: 'a, 'c, I: ImageProvider> {
    decoder: libipt::block::BlockDecoder<'a, 'c>,
    // decoder holds a raw pointer to the buffer, which must outlive it
    _buffer: &'b [u8],
    image: Rc<RefCell<I>>,
    tsc_conversion: TscConversion,
    pending_synth_event: Option<SynthEvent>,
    cur_metrics: Metrics,
    last_branch_reason: Class,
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

        Ok(Self {
            decoder,
            _buffer: buffer,
            image: image_provider_cell,
            tsc_conversion: metadata.tsc_info,
            pending_synth_event: None,
            cur_metrics: Metrics::constant(0),
            last_branch_reason: Class::Unknown,
            decoder_state: DecoderState::SyncForward,
        })
    }
}

impl<I: ImageProvider> BlockSynthesizer<'_, '_, '_, I> {
    #[inline]
    pub fn offset(&self) -> Option<u64> {
        self.decoder.offset().ok()
    }

    #[inline]
    pub fn metrics(&self) -> Metrics {
        self.cur_metrics
    }

    fn update_state(&mut self, status: Status) {
        if let Ok((tsc, _, _)) = self.decoder.time() {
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

        if status.eos() {
            self.decoder_state = DecoderState::Finished;
        } else if status.event_pending() {
            self.decoder_state = DecoderState::ReadEvent {
                continue_resync: false,
            };
        } else {
            self.decoder_state = DecoderState::ReadBlock;
        }
    }

    fn preprocess_event(&mut self, event: &Event) {
        match event.event_type() {
            EventType::AsnycDisabled(_) | EventType::Disabled(_) => {
                self.pending_synth_event = Some(SynthEvent::TracingDisabled);
            }
            EventType::Enabled(_) => {
                self.pending_synth_event = Some(SynthEvent::TracingEnabled);
            }
            _ => {}
        }

        match event.event_type() {
            EventType::AsyncBranch(_) | EventType::AsyncPaging(_) | EventType::Paging(_) => {
                // these events indicate out-of-the-ordinary control flow (e.g., trap to kernel)
                self.last_branch_reason = Class::Unknown;
            }
            EventType::Enabled(_) => {
                // after tracing is re-enabled, we could be anywhere in the program and
                // don't know how we got there
                self.last_branch_reason = Class::Unknown;
            }
            EventType::Overflow(_) => {
                // after the overflow is cleared, we could be arbitrarily further into the program
                self.last_branch_reason = Class::Unknown;
            }
            _ => {}
        }
    }
}

impl<I: ImageProvider> FallibleIterator for BlockSynthesizer<'_, '_, '_, I> {
    type Item = SynthEvent;
    type Error = PtError;

    fn next(&mut self) -> Result<Option<Self::Item>, Self::Error> {
        loop {
            if let Some(event) = self.pending_synth_event.take() {
                return Ok(Some(event));
            }

            match self.decoder_state {
                DecoderState::Finished => {
                    return Ok(None);
                }
                DecoderState::Resync => {
                    self.last_branch_reason = Class::Unknown;
                    match self.decoder.resync() {
                        Ok(new_status) => {
                            self.update_state(new_status);
                            // resync() returns ip_suppressed to indicate it resync-ed in an
                            // area where tracing was disabled
                            if new_status.ip_supressed() {
                                return Ok(Some(SynthEvent::TracingDisabled));
                            }
                        }
                        Err(err) => match err.code() {
                            PtErrorCode::EventIgnored => {
                                self.decoder_state = DecoderState::ReadEvent {
                                    continue_resync: true,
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
                    self.last_branch_reason = Class::Unknown;
                    // only fails if a bad packet is encountered, which is unrecoverable
                    let new_status = self.decoder.sync_forward()?;
                    self.update_state(new_status);
                    return Ok(Some(SynthEvent::ResyncedToPSB));
                }
                DecoderState::ReadEvent { continue_resync } => {
                    match self.decoder.event() {
                        Ok((event, status)) => {
                            self.update_state(status);
                            if !matches!(self.decoder_state, DecoderState::Finished) {
                                if continue_resync {
                                    self.decoder_state = DecoderState::Resync;
                                }
                                if !event.status_update() {
                                    self.preprocess_event(&event);
                                    return Ok(Some(SynthEvent::Event(event)));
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
                    match self.decoder.decode_next() {
                        Ok((block, status)) => {
                            self.update_state(status);
                            self.cur_metrics.insn_count += block.ninsn() as u64;
                            let block_sym = self.image.borrow_mut().resolve_symbol(block.ip()).ok();
                            let last_branch_reason = self.last_branch_reason;
                            self.last_branch_reason = block.class();
                            return Ok(Some(SynthEvent::NewBlock {
                                block,
                                block_sym,
                                branch_reason: last_branch_reason,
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
