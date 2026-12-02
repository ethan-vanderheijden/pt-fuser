use fallible_iterator::FallibleIterator;
pub use libipt::enc_dec_builder::{Cpu, CpuVendor, Frequency};
use libipt::{
    block::Block,
    error::PtError,
    event::{Event as libiptEvent, EventType as libiptEventType},
    image::Image,
    insn::Class,
};

use pt_fuser::trace::{
    SymbolInfo, Trace,
    builder::{BuilderResult, FrameCompletionOptions, PausedTraceBuilder, TraceBuilder},
    metrics::Metrics,
    trace_annotation::{DataRateEnd, DataRateStart},
    trace_error::{DataCollectionError, KnownError, TraceInterrupted},
};
use regex::Regex;
use tracing::{error, info, warn};

use crate::{
    data_rate::DataRateHistogram,
    intel_pt_decoders::{BlockSynthesizer, SynthEvent},
};

pub trait ImageProvider {
    type ReadError: std::error::Error;
    type SymbolError: std::error::Error;

    /// Reads a chunk of data from the process's memory. Returns the number of bytes read.
    fn read_chunk(&mut self, buffer: &mut [u8], vaddr: u64) -> Result<usize, Self::ReadError>;
    /// Resolves the symbol name based on the virtual address. The returned symbol's offset must be in the virtual address space.
    fn resolve_symbol(&mut self, vaddr: u64) -> Result<SymbolInfo, Self::SymbolError>;
}

/// Creates a symbol for a frame whose symbol information isn't known.
/// Unknown frames can be recognized with `is_unknown`.
fn fallback_symbol() -> SymbolInfo {
    SymbolInfo {
        name: "[unknown]".to_string(),
        vaddr_start: 0,
        size: 0,
    }
}

fn is_unknown(symbol: &SymbolInfo) -> bool {
    symbol.vaddr_start == 0
}

/// Returns how many frames up the callstack the address is contained in, or None if it's not contained in any frame.
fn contained_in_callstack(builder: &TraceBuilder, addr: u64) -> Option<usize> {
    for i in 1..builder.callstack_depth() {
        let symbol = builder.get_frame_symbol(i);
        if symbol.contains(addr) {
            return Some(i);
        }
    }
    None
}

enum BuilderState {
    InProgress(TraceBuilder),
    Paused(PausedTraceBuilder),
}

struct Transformer<'a, 'b: 'a, 'c, I: ImageProvider> {
    decoder: BlockSynthesizer<'a, 'b, 'c, I>,
    target_symbol: Regex,
    frame_completion_options: FrameCompletionOptions,
    traces_left: Option<usize>,
    data_rate_tracker: Option<DataRateHistogram>,
    builder: Option<BuilderState>,
    on_progress: Option<Box<dyn FnMut(u64)>>,
}

impl<'a, 'b: 'a, 'c, I: ImageProvider> Transformer<'a, 'b, 'c, I> {
    pub fn new(
        decoder: BlockSynthesizer<'a, 'b, 'c, I>,
        opts: ConversionOpts,
    ) -> Result<Self, PtError> {
        Ok(Self {
            decoder,
            target_symbol: opts.target_symbol,
            frame_completion_options: opts.frame_completion_options,
            traces_left: opts.max_traces,
            data_rate_tracker: opts.data_rate_tracker,
            builder: None,
            on_progress: opts.on_progress,
        })
    }

    fn process_call_event(
        &self,
        mut builder: TraceBuilder,
        call_target: SymbolInfo,
        when: Metrics,
    ) -> BuilderResult {
        let root_frame = builder.get_frame_symbol(builder.callstack_depth() - 1);
        if &call_target == root_frame {
            error!(
                "A function was called at timestamp={}, but that function is the same as the root function of the \
                current trace. Unless this is supposed to be a recursive function, it likely means the root frame \
                already returned, but we missed it due to a trace error. In this case, the trace is corrupted beyond \
                repair, so we will end it now.",
                when.ts
            );
            let depth = builder.callstack_depth();
            self.process_return_event(builder, depth, when)
        } else {
            builder.push_frame(when, call_target);
            if let Some(tracker) = &self.data_rate_tracker {
                builder.add_annotation::<DataRateStart>(tracker.rate());
            }
            BuilderResult::Builder(builder)
        }
    }

    fn process_return_event(
        &self,
        mut builder: TraceBuilder,
        levels: usize,
        when: Metrics,
    ) -> BuilderResult {
        for i in 1..=levels {
            if let Some(tracker) = &self.data_rate_tracker {
                builder.add_annotation::<DataRateEnd>(tracker.rate());
            }
            builder = match builder
                .complete_frame(when, Some(self.frame_completion_options))
                .expect("Failed to complete stack frame")
            {
                BuilderResult::Completed(trace) => {
                    if i != levels {
                        warn!(
                            "At time {}, tried returning {} levels but trace ended after {} levels.",
                            when.ts, levels, i
                        );
                    }
                    return BuilderResult::Completed(trace);
                }
                BuilderResult::Builder(builder_result) => builder_result,
            }
        }
        BuilderResult::Builder(builder)
    }

    fn disable_tracing(&mut self, when: Metrics) {
        info!("Disabling tracing at time {}", when);
        if let Some(builder_state) = self.builder.take() {
            match builder_state {
                BuilderState::InProgress(builder) => {
                    self.builder = Some(BuilderState::Paused(builder.pause(when)));
                }
                BuilderState::Paused(builder) => {
                    error!(
                        "Received Disabled event while trace is already paused (as time {})!",
                        when
                    );
                    self.builder = Some(BuilderState::Paused(builder));
                }
            }
        }
    }

    fn enable_tracing(&mut self, when: Metrics) {
        info!("Enabling tracing at time {}", when);
        if let Some(builder_state) = self.builder.take() {
            match builder_state {
                BuilderState::InProgress(builder) => {
                    error!(
                        "Received Enabled event while trace is already in progress (as time {})!",
                        when
                    );
                    self.builder = Some(BuilderState::InProgress(builder));
                }
                BuilderState::Paused(builder) => {
                    self.builder = Some(BuilderState::InProgress(builder.resume(when)));
                }
            }
        }
    }

    fn process_event(&mut self, event: libiptEvent, when: Metrics) {
        match event.event_type() {
            libiptEventType::AsnycDisabled(_)
            | libiptEventType::AsyncBranch(_)
            | libiptEventType::AsyncPaging(_) => {
                if let Some(BuilderState::InProgress(builder)) = &mut self.builder {
                    builder.event_occured(TraceInterrupted::ID, when);
                }
            }
            libiptEventType::Overflow(_) => {
                if let Some(BuilderState::InProgress(builder)) = &mut self.builder {
                    builder.event_occured(DataCollectionError::ID, when);
                }
            }
            _ => {}
        }
    }

    fn process_block(
        &mut self,
        block: Block,
        block_sym: Option<SymbolInfo>,
        branch_reason: Class,
        when: Metrics,
    ) -> Option<Trace> {
        let block_sym = block_sym.unwrap_or_else(fallback_symbol);

        info!("{:?} into {}", branch_reason, block_sym);
        info!("at time {} with ip {}", when, block.ip());

        // How we handle [unknown] frames
        // ------------------------------
        // When we hit an unknown symbol, we push it onto the callstack.
        // We wait until we see a branch target that lands in a known symbol, at which point
        // we pop off the unknown frame. If the known symbol is higher up the callstack,
        // we pop off frames until we get there. Otherwise, we treat it as a new call.
        // INVARIANT: at most, there is a single unknown frame at the top of the callstack.

        // Here's how we detect calls and returns
        // --------------------------------------
        // If current frame is unknown:
        //    if target address is X levels up the callstack -> return X levels
        //       (handles case where function calls into an unknown symbol that eventually returns)
        //    if target address is in a known symbol -> return 2 levels + call
        //       (either a function executing unknown code [probably library function] calls a known symbol;
        //        in this rare case, we only want to return one level)
        //       (or trace decoding errored inside the unknown symbol, and by now, the unknown symbol and it's
        //        parent frame are done; in this rare case, we want to return two levels)
        // Otherwise if target address isn't inside the current frame:
        //    if there is an explicit CALL instruction -> call
        //    if target address is X levels up the callstack -> return X levels
        //       (can handle exotic control flows that return without a RET instruction, e.g. thrown exceptions)
        //    if there is an explicit RET instruction AND only one incomplete frame -> return 1 level
        //       (handles the corner case where the callstack is empty and it's time to finsh the trace)
        //    else -> call
        //       (handles indirect function calls)

        if let Some(builder) = self.builder.take() {
            let builder = match builder {
                BuilderState::InProgress(trace_builder) => trace_builder,
                BuilderState::Paused(_) => {
                    error!(
                        "Decoding a block but the trace is paused (as time {})!",
                        when
                    );
                    self.builder = Some(builder);
                    return None;
                }
            };

            let current_sym = builder.get_frame_symbol(0);

            let builder_result = if is_unknown(current_sym) {
                if !is_unknown(&block_sym) {
                    if let Some(levels) = contained_in_callstack(&builder, block.ip()) {
                        self.process_return_event(builder, levels, when)
                    } else {
                        match self.process_return_event(builder, 2, when) {
                            BuilderResult::Builder(new_builder) => {
                                self.process_call_event(new_builder, block_sym, when)
                            }
                            r => r,
                        }
                    }
                } else {
                    BuilderResult::Builder(builder)
                }
            } else if !current_sym.contains(block.ip()) {
                let returning_levels = contained_in_callstack(&builder, block.ip()).or(
                    if (branch_reason == Class::Return) && builder.callstack_depth() == 1 {
                        Some(1)
                    } else {
                        None
                    },
                );

                match returning_levels {
                    Some(levels) if branch_reason != Class::Call => {
                        self.process_return_event(builder, levels, when)
                    }
                    _ => self.process_call_event(builder, block_sym, when),
                }
            } else if branch_reason == Class::Call {
                // function was probably called recursively
                self.process_call_event(builder, block_sym, when)
            } else {
                BuilderResult::Builder(builder)
            };

            match builder_result {
                BuilderResult::Builder(new_builder) => {
                    self.builder = Some(BuilderState::InProgress(new_builder));
                }
                BuilderResult::Completed(trace) => {
                    info!("Trace completed at time {}!", when);
                    return Some(trace);
                }
            }
        } else if !is_unknown(&block_sym) && self.target_symbol.is_match(&block_sym.name) {
            info!("Starting trace: symbol={}", block_sym.name);
            let mut new_builder = TraceBuilder::new(when, block_sym);
            new_builder.new_event(
                DataCollectionError::ID,
                DataCollectionError::NAME.to_string(),
                DataCollectionError::DESC.to_string(),
            );
            new_builder.new_event(
                TraceInterrupted::ID,
                TraceInterrupted::NAME.to_string(),
                TraceInterrupted::DESC.to_string(),
            );
            self.builder = Some(BuilderState::InProgress(new_builder));
        }
        None
    }

    fn produce_trace(&mut self) -> Result<Option<Trace>, PtError> {
        loop {
            let Some(synth_event) = self.decoder.next()? else {
                return Ok(None);
            };

            if let Some(on_offset) = &mut self.on_progress
                && let Some(cur_offset) = self.decoder.offset()
            {
                on_offset(cur_offset);
            }

            let cur_metrics = self.decoder.metrics();

            match synth_event {
                SynthEvent::NewBlock {
                    block,
                    block_sym,
                    branch_reason,
                } => {
                    if let Some(tracker) = &mut self.data_rate_tracker
                        && let Some(offset) = self.decoder.offset()
                    {
                        tracker.update(offset, cur_metrics.ts);
                    }

                    if let Some(finished_trace) =
                        self.process_block(block, block_sym, branch_reason, cur_metrics)
                    {
                        return Ok(Some(finished_trace));
                    }
                }
                SynthEvent::Event(event) => {
                    self.process_event(event, cur_metrics);
                }
                SynthEvent::TracingDisabled => {
                    self.disable_tracing(cur_metrics);
                }
                SynthEvent::TracingEnabled => {
                    self.enable_tracing(cur_metrics);
                }
                SynthEvent::ResyncedToPSB => {
                    if self.builder.is_some() {
                        error!("Discarding trace as we sync to the next PSB!");
                        self.builder = None;
                    }
                }
            }
        }
    }
}

impl<I: ImageProvider> FallibleIterator for Transformer<'_, '_, '_, I> {
    type Item = Trace;
    type Error = PtError;

    fn next(&mut self) -> Result<Option<Self::Item>, Self::Error> {
        if let Some(traces_left) = &mut self.traces_left {
            if *traces_left == 0 {
                return Ok(None);
            } else {
                *traces_left -= 1;
            }
        }
        self.produce_trace()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TscConversion {
    pub time_shift: u16,
    pub time_mult: u32,
}

impl TscConversion {
    pub fn convert(&self, tsc: u64) -> u64 {
        let product = (tsc as u128) * (self.time_mult as u128);
        (product >> self.time_shift) as u64
    }
}

pub struct ConversionOpts {
    pub target_symbol: Regex,
    pub frame_completion_options: FrameCompletionOptions,
    pub max_traces: Option<usize>,
    pub data_rate_tracker: Option<DataRateHistogram>,
    /// Called on every decode step with the decoder's byte offset into the trace data.
    pub on_progress: Option<Box<dyn FnMut(u64)>>,
}

#[derive(Debug, Clone, Copy)]
pub struct TraceMetadata {
    pub cpu_info: Cpu,
    pub frequency_info: Frequency,
    pub tsc_info: TscConversion,
}

pub fn convert<'a, 'b: 'a, 'c, I: ImageProvider + 'a + 'c>(
    data: &'a mut [u8],
    decoder_image: &'b mut Image<'c>,
    image_provider: I,
    metadata: &TraceMetadata,
    opts: ConversionOpts,
) -> Result<impl FallibleIterator<Item = Trace, Error = PtError> + 'a, PtError> {
    let block_synth = BlockSynthesizer::new(data, decoder_image, image_provider, metadata)?;
    Transformer::new(block_synth, opts)
}
