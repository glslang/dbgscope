use std::fmt;

use super::{PoolBackend, PoolState};

pub(crate) const PAGE_SIZE: u64 = 0x1000;
pub(crate) const VS_SIGNATURE: u16 = 0x2bed;
/// The granularity of a VS chunk: `_HEAP_VS_CHUNK_HEADER.Sizes` counts in units of this many
/// bytes, and `nt!RtlpHpVsContextAllocate` moves a user block by one of them
/// (`snapshot::PoolRegion::vs_skips_page_end`).
pub(crate) const VS_UNIT: u64 = 16;
pub(crate) const PAGE_SEGMENT_SIGNATURE: u64 = 0xa2e6_4ead_a2e6_4ead;
pub(crate) const DESCRIPTOR_TREE_SIGNATURE: u32 = 0xccdd_ccdd;

/// `_HEAP_PAGE_RANGE_DESCRIPTOR.RangeFlags`: the page range is in use.
///
/// Set on **every** unit descriptor of the range, not just its first, so on its own it says
/// nothing about what formats the range's contents — see [`descriptor_backend`].
pub(crate) const DESCRIPTOR_FLAG_ALLOCATED: u8 = 0x01;
/// This descriptor is the first of its page range, so its `UnitSize`, `Key` and
/// `TreeSignature` are the range's own. Interior units carry `UnitOffset` back to it instead.
pub(crate) const DESCRIPTOR_FLAG_FIRST: u8 = 0x02;
/// The subsegment is a VS one. Only meaningful together with [`DESCRIPTOR_FLAG_SUBSEGMENT`].
pub(crate) const DESCRIPTOR_FLAG_VS: u8 = 0x04;
/// The range holds a subsegment — an `_HEAP_LFH_SUBSEGMENT`, or an `_HEAP_VS_SUBSEGMENT`
/// when [`DESCRIPTOR_FLAG_VS`] is set too — rather than one plain page-range allocation.
pub(crate) const DESCRIPTOR_FLAG_SUBSEGMENT: u8 = 0x08;

/// Which allocator formats the contents of a page range, from its descriptor's `RangeFlags`.
///
/// These four bits are the kernel's own reading, taken from `nt` on Server 26100:
/// `nt!RtlpHpFreeHeap` walks back to the range's first descriptor and dispatches on the flags
/// byte, requiring `0x0b` for the LFH path, exactly `0x0f` for `RtlpHpVsContextFree`, and only
/// `flags & 3 == 3` for a plain page range. The two producers agree: `RtlpHpSegLfhAllocate`
/// asks `RtlpHpSegPageRangeAllocate` for `0x08` and `RtlpHpSegVsAllocate` for `0x0c`, and the
/// allocator masks the caller's request with `0x0c` before adding `0x01` to every unit of the
/// range.
///
/// Reading `0x01` as "LFH" instead — as this did until it was measured — makes *every*
/// allocated range look like an LFH subsegment: VS subsegments (`0x0f`), page-range and large
/// allocations (`0x03`) and Verifier special pool (`0x03`) all have it set. Their contents
/// then fail to decode as a subsegment header and the whole range is dropped, which is the
/// silent coverage loss behind glslang/dbgscope#90.
pub(crate) fn descriptor_backend(flags: u8) -> PoolBackend {
    if flags & DESCRIPTOR_FLAG_SUBSEGMENT == 0 {
        PoolBackend::Segment
    } else if flags & DESCRIPTOR_FLAG_VS != 0 {
        PoolBackend::Vs
    } else {
        PoolBackend::Lfh
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Descriptor {
    pub unit_size: u32,
    pub flags: u8,
    /// Whether this descriptor is the first of its page range, and so whether the fields
    /// decoded from it describe a range at all.
    pub first: bool,
}

impl Descriptor {
    /// Whether the range this descriptor belongs to is in use.
    pub(crate) fn allocated(&self) -> bool {
        self.flags & DESCRIPTOR_FLAG_ALLOCATED != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VsSizes {
    pub size: u16,
    pub previous_size: u16,
    pub allocated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PoolHeader {
    pub previous_size: u8,
    pub block_size: u8,
    pub pool_type: u8,
    pub pool_index: u8,
    pub tag: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PoolHeaderLayout {
    pub size: usize,
    pub previous_size: usize,
    pub pool_index: usize,
    pub block_size: usize,
    pub pool_type: usize,
    pub tag: usize,
}

fn range(bytes: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    bytes.get(offset..offset.checked_add(size)?)
}

pub(crate) fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        range(bytes, offset, 2)?.try_into().ok()?,
    ))
}

pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        range(bytes, offset, 4)?.try_into().ok()?,
    ))
}

pub(crate) fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        range(bytes, offset, 8)?.try_into().ok()?,
    ))
}

pub(crate) fn decode_descriptor(word: u32) -> Option<Descriptor> {
    let unit_size = word & 0x00ff_ffff;
    let flags = (word >> 24) as u8;
    (unit_size != 0).then_some(Descriptor {
        unit_size,
        flags,
        first: flags & DESCRIPTOR_FLAG_FIRST != 0,
    })
}

pub(crate) fn decode_descriptor_at(
    bytes: &[u8],
    offset: usize,
    descriptor_size: usize,
    unit_size_offset: usize,
    flags_offset: usize,
) -> Option<Descriptor> {
    let descriptor = range(bytes, offset, descriptor_size)?;
    let unit_width = descriptor_size.checked_sub(unit_size_offset)?.min(3);
    if unit_width == 0 {
        return None;
    }
    let unit_bytes = range(descriptor, unit_size_offset, unit_width)?;
    let unit_size = unit_bytes
        .iter()
        .enumerate()
        .fold(0u32, |value, (shift, byte)| {
            value | (u32::from(*byte) << (shift * 8))
        });
    let flags = *descriptor.get(flags_offset)? as u32;
    decode_descriptor(unit_size | (flags << 24))
}

/// Whether a `_HEAP_PAGE_SEGMENT.Signature` authenticates the segment.
///
/// Two mixes exist in the wild and both are accepted, because rejecting a segment is not a
/// soft failure — it discards every chunk inside it, and rejecting *all* segments makes the
/// walk quietly return an empty pool:
///
/// * older builds fold [`PAGE_SEGMENT_SIGNATURE`] into the mix;
/// * **Windows 26100** dropped it, leaving `segment ^ context ^ heap_key`.
///
/// Accepting either is safe: both are exact 64-bit comparisons against values derived from
/// the segment's own address and the per-boot heap key, so a false accept is not a practical
/// risk. Verified on Server 26100.32995, where two independent segments matched the
/// constant-free form exactly and the constant-bearing form not at all.
pub(crate) fn valid_page_segment_signature(
    signature: u64,
    segment: u64,
    context: u64,
    heap_key: u64,
) -> bool {
    let mixed = segment ^ context ^ heap_key;
    signature == mixed ^ PAGE_SEGMENT_SIGNATURE || signature == mixed
}

pub(crate) fn valid_descriptor_tree_signature(signature: u32) -> bool {
    signature == DESCRIPTOR_TREE_SIGNATURE
}

/// Windows VS headers encode both size words with the heap key and header address.
///
/// Unconditional: whether the values are believable is [`decode_vs_chunk`]'s question, and a
/// header refused there still has to be able to say what it decoded to.
pub(crate) fn decode_vs_sizes(encoded: u64, header: u64, heap_key: u64) -> VsSizes {
    let decoded = encoded ^ heap_key ^ header;
    VsSizes {
        size: (decoded >> 16) as u16,
        previous_size: (decoded >> 32) as u16,
        allocated: (decoded >> 48) as u8 != 0,
    }
}

/// One `_HEAP_VS_CHUNK_HEADER`, in bytes rather than in the sixteen-byte units it stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VsChunk {
    /// The chunk's whole extent, its own headers included.
    pub size: usize,
    /// What this header says the chunk *before* it measured.
    ///
    /// The kernel keeps the chain so a free can coalesce backwards, which makes it a
    /// corroboration of the walk's own forward stride that costs nothing: walking forward, the
    /// next chunk's `previous_size` must equal this chunk's `size`. It is also the check that
    /// separates the two explanations for a refused header — a chain that holds either side of
    /// one bad chunk is a header rewritten while we read it, a chain that never holds says the
    /// field or the starting offset is wrong and everything decoded after it is fiction.
    pub previous_size: usize,
    pub allocated: bool,
}

/// Why a VS chunk header was not believed, and the decoded values that say so.
///
/// Same division of labour as [`LfhRejection`]: the failing predicate is prose with no digits
/// in it, so `PoolDiagnostics` keeps the shapes apart while folding the numbers, and the values
/// travel as numbers so a sample of each shape carries real ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VsRejection {
    /// The predicate that failed, as prose with no digits in it.
    pub reason: &'static str,
    pub size: usize,
    pub previous_size: usize,
    /// The `Sizes` word as read, so a refused header can be re-decoded by hand against another
    /// candidate mix without another walk of the target.
    pub encoded: u64,
}

impl fmt::Display for VsRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} (size {:#x}, previous size {:#x}, encoded {:#018x})",
            self.reason, self.size, self.previous_size, self.encoded
        )
    }
}

/// Decodes a VS chunk header, or says which plausibility check it failed.
///
/// `header_bytes` is the chunk header plus the pool header it carries — the smallest extent a
/// chunk can occupy and still be one. `subsegment_end` is one past the last byte of the
/// subsegment the chunk belongs to.
///
/// The end test is `>` and not `>=` deliberately: a subsegment's last chunk reaches its
/// boundary exactly, and refusing that would reject a well-formed chunk from every subsegment
/// that is fully occupied.
pub(crate) fn decode_vs_chunk(
    encoded: u64,
    header_address: u64,
    heap_key: u64,
    header_bytes: usize,
    subsegment_end: u64,
) -> Result<VsChunk, VsRejection> {
    let sizes = decode_vs_sizes(encoded, header_address, heap_key);
    let size = usize::from(sizes.size).saturating_mul(VS_UNIT as usize);
    let previous_size = usize::from(sizes.previous_size).saturating_mul(VS_UNIT as usize);
    let reject = |reason| {
        Err(VsRejection {
            reason,
            size,
            previous_size,
            encoded,
        })
    };
    // Its own reason rather than a case of "smaller than its headers": a zero size is what an
    // uninitialised or wrongly keyed word decodes to, and it is also the one value the walk
    // could not stride by even if it believed it.
    if size == 0 {
        return reject("the size word decodes to zero");
    }
    if size < header_bytes {
        return reject("the chunk is smaller than its own headers");
    }
    if header_address.saturating_add(size as u64) > subsegment_end {
        return reject("the chunk runs past the end of its subsegment");
    }
    Ok(VsChunk {
        size,
        previous_size,
        allocated: sizes.allocated,
    })
}

pub(crate) fn valid_vs_signature(signature: u16) -> bool {
    signature == VS_SIGNATURE
}

pub(crate) fn decode_lfh_offsets(encoded: u32, subsegment: u64, lfh_key: u32) -> (u16, u16) {
    // EncodedData is one 32-bit value. Decoding the halves independently loses
    // the upper half of LfhKey and produces a bogus FirstBlockOffset.
    let decoded = encoded ^ lfh_key ^ (subsegment >> 12) as u32;
    (decoded as u16, (decoded >> 16) as u16)
}

/// The smallest LFH block the kernel buckets. Anything under it is a misread, not a bucket.
const LFH_MIN_BLOCK_SIZE: u32 = 8;

/// How an `_HEAP_LFH_SUBSEGMENT` header divides its page range into slots.
///
/// A **slot** is a block-sized step through the range, and is what the block bitmap is indexed by.
/// Not every slot is a block: `nt` withholds the ones that would lie across a page boundary, and
/// `BlockCount` leaves those out while the addresses and the bitmap do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LfhSubsegment {
    pub block_size: u32,
    /// Where the first slot starts, past the header and block bitmap.
    pub first: usize,
    /// `BlockCount + WitheldBlockCount`: how many slots the range holds. The withheld ones are
    /// spread through it rather than collected at its end, so there are blocks past slot
    /// `BlockCount - 1`.
    pub slots: usize,
    /// Whether the allocator withheld any of them, which is also whether a slot lying across a
    /// page boundary is one it withheld rather than a block it hands out.
    pub withholds: bool,
}

/// Why an LFH subsegment header was not believed, and the decoded values that say so.
///
/// The failing predicate is spelled out in words while the values stay numbers, because
/// `PoolDiagnostics` collapses messages by shape — numbers fold into `#`, words do not. A walk
/// therefore reports how many subsegments failed *each* check, and keeps a verbatim sample of
/// each with its numbers intact. That is what separates the two explanations for a rejection
/// that a bare count cannot: a header rewritten by the running target between our reads fails
/// the way a half-built subsegment does and in varying ways, while a field we are decoding
/// wrongly fails the same way every time, with values that never look like a bucket size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LfhRejection {
    /// The predicate that failed, as prose with no digits in it.
    pub reason: &'static str,
    pub block_size: u32,
    pub blocks: usize,
    pub withheld: usize,
    pub first: usize,
    pub region_size: usize,
    /// `BlockOffsets.EncodedData` as read, so a rejected header can be re-decoded by hand
    /// against another candidate mix without another walk of the target.
    pub encoded: u32,
}

impl fmt::Display for LfhRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} (block size {:#x}, {} blocks and {} withheld at offset {:#x} of a {:#x} byte range, \
             encoded {:#010x})",
            self.reason,
            self.block_size,
            self.blocks,
            self.withheld,
            self.first,
            self.region_size,
            self.encoded
        )
    }
}

/// Decodes an LFH subsegment header, or says which plausibility check it failed.
///
/// `blocks` and `withheld` are the header's `BlockCount` and `WitheldBlockCount`, and
/// `region_size` is the byte length the page-range descriptor gave for this range.
///
/// `nt!RtlpHpLfhSubsegmentInitialize` divides that range by the bucket's block size after reserving
/// `FirstBlockOffset` for the header and block bitmap, and stores the quotient in `BlockCount`; a
/// range over 64 KB ends in an uncommitted page, which is left out of the division. It then calls
/// `RtlpHpLfhSubsegmentSetWitheldBlocks`, which marks the slot lying across each page boundary
/// inside the range, and moves that many out of `BlockCount` into `WitheldBlockCount` (ARM64
/// 26100.10248). So it is the **sum** that fits the range by construction, and the sum that says
/// how far the blocks reach: sizing by `BlockCount` stops as many slots short as were withheld, and
/// most of those are ordinary blocks (glslang/dbgscope#214). A header that does not fit is one we
/// misread or one that was mid-rewrite while we read it.
pub(crate) fn decode_lfh_subsegment(
    encoded: u32,
    subsegment: u64,
    lfh_key: u32,
    blocks: usize,
    withheld: usize,
    region_size: usize,
) -> Result<LfhSubsegment, LfhRejection> {
    let (decoded_block_size, decoded_first) = decode_lfh_offsets(encoded, subsegment, lfh_key);
    let block_size = u32::from(decoded_block_size);
    let first = usize::from(decoded_first);
    let reject = |reason| {
        Err(LfhRejection {
            reason,
            block_size,
            blocks,
            withheld,
            first,
            region_size,
            encoded,
        })
    };

    // Both fields zero is a range committed but not yet made into a subsegment: the encoding
    // mixes in the subsegment's own address, so an initialised header practically cannot
    // encode to zero. Worth its own reason — it is the shape of a race, not of a misdecode.
    if encoded == 0 && blocks == 0 {
        return reject("header is not initialised");
    }
    if blocks == 0 {
        return reject("block count is zero");
    }
    if block_size < LFH_MIN_BLOCK_SIZE {
        return reject("block size is below the eight byte minimum");
    }
    if first >= region_size {
        return reject("first block offset is past the end of the range");
    }
    let slots = blocks + withheld;
    if slots.saturating_mul(block_size as usize) > region_size - first {
        return reject("the blocks overrun the range");
    }
    Ok(LfhSubsegment {
        block_size,
        first,
        slots,
        withholds: withheld != 0,
    })
}

/// How an allocator arranges an LFH subsegment's `BlockBitmap`.
///
/// Both PDBs type the field as one `ULONGLONG` and say nothing about what is packed into it, and
/// `nt` and `ntdll` pack it differently. So which arrangement applies is a fact about **which
/// allocator the schema was resolved from** — `PoolLayout::is_user` — never about a build
/// number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LfhBitmap {
    /// `ntdll`'s: each 64-bit word covers 32 blocks, with their busy bits in its low half and
    /// each block's unused-bytes bit 32 above its busy bit. Read out of the routine `HeapWalk`
    /// reaches, `ntdll!RtlpHpLfhSubsegmentWalk`, which tests `1 << (slot & 31)` against the low
    /// 32 bits of word `slot >> 5` — `mov eax,[r15+rax*8]` / `bt rax,rcx` on x64 26100.8972,
    /// `ldr x9,[x23,x9,lsl #3]` / `uxtw` / `tst` on ARM64 26100.1 — and retires a delay-freed
    /// block by clearing bit `slot & 31` and bit `32 + (slot & 31)` of that word together
    /// (2026-09-23). A live ARM64 subsegment of 62 blocks agreed with `HeapWalk` slot for slot
    /// read this way, and disagreed in 17 of its 62 slots read the [`Self::AdjacentPairs`] way.
    SplitWord,
    /// `nt`'s: one bit per block, 64 to a word — bit `slot & 63` of word `slot >> 6`, set when
    /// the block is busy. Since a word is eight little-endian bytes, that is bit `slot` of the
    /// bitmap counted from bit 0 of its first byte, with no gaps.
    ///
    /// Read out of `nt`'s own code on both architectures, 2026-09-23, from the repository's
    /// sample dumps. The bit-level authority is
    /// `nt!RtlpHpLfhSubsegmentSetWitheldBlocks`, which withholds block `rdx` with
    /// `shr rdx,6` / `and r8d,3Fh` / `bts rcx,r8` against `BlockBitmap` itself (x64 26100.32995,
    /// `081226-2187-01.dmp`). Three more agree with it:
    /// `nt!RtlpHpLfhBlockBitmapInitialize` zeroes `ceil(n / 64)` words and sets the top
    /// `(-n) & 63` bits of the last; `nt!RtlpHpLfhSubsegmentCountAllocatedBlocks` popcounts
    /// whole words and subtracts both that padding and `WitheldBlockCount`; and ARM64 26100's
    /// `nt!RtlpHpLfhBlockBitmapAllocateNonAtomic` (`082126-7015-01.dmp`) finds a free block by
    /// inverting a word and masking the bit it picks `& 0x3F`. ARM64's
    /// `CountAllocatedBlocks` is the same routine instruction for instruction, over NEON
    /// `cnt`/`uaddlv` instead of `popcnt`, and `_HEAP_LFH_SUBSEGMENT` has the same offsets on
    /// both — so this arrangement is `nt`'s, not x64 `nt`'s.
    ///
    /// The `n` those routines size by is `BlockCount + WitheldBlockCount`, which is
    /// [`LfhSubsegment::slots`] and what [`Self::bytes_for`] and [`Self::normalise`] are given.
    /// `BlockCount` alone stops *inside* the bitmap, short of blocks that are really there.
    ///
    /// **Withheld slots read busy and are not allocations.** `SetWitheldBlocks` sets the bit of
    /// each slot that straddles a page boundary, wherever in the subsegment that falls — they
    /// are not a run of high slots this can leave off the end.
    ///
    /// **Confirmed against a live pool**, which no crash dump here could answer — both sample
    /// dumps are minidumps whose `nt!ExPoolState` does not read. Measured on a live x64 kernel
    /// (Server 26100.33438) 2026-09-23: subsegment `0xffffac09de402000` had `BlockCount` 171,
    /// `WitheldBlockCount` 14 and `FreeCount` 0, with `CommitStateOffset - 8` = 3 words all
    /// `0xffffffffffffffff` — popcount 192 less 7 padding bits and 14 withheld is exactly its
    /// 171 allocated blocks. Read two bits per block, as this was until then, it sized the read
    /// at `ceil(171 / 4)` = 43 bytes against a 24-byte bitmap and reported every slot above ~96
    /// free, which `!pool` contradicted block for block.
    ContiguousBits,
}

impl LfhBitmap {
    /// How many bytes of `BlockBitmap` cover `slots` slots in this arrangement.
    pub(crate) fn bytes_for(self, slots: usize) -> usize {
        match self {
            Self::SplitWord => slots.div_ceil(32).saturating_mul(8),
            Self::ContiguousBits => slots.div_ceil(64).saturating_mul(8),
        }
    }

    /// Where `slot`'s busy bit is, counting from bit 0 of the bitmap's first byte.
    fn busy_bit(self, slot: usize) -> Option<usize> {
        match self {
            Self::SplitWord => (slot / 32).checked_mul(64)?.checked_add(slot % 32),
            // word `slot >> 6`, bit `slot & 63`, little-endian: bit `slot` outright.
            Self::ContiguousBits => Some(slot),
        }
    }

    /// The busy bits of the first `slots` slots, one bit per slot, which is the only form
    /// [`lfh_bitmap_state`] reads. `None` when `bitmap` stops short of a slot's busy bit.
    pub(crate) fn normalise(self, bitmap: &[u8], slots: usize) -> Option<Vec<u8>> {
        let mut busy = vec![0u8; slots.div_ceil(8)];
        for slot in 0..slots {
            let bit = self.busy_bit(slot)?;
            if (*bitmap.get(bit / 8)? >> (bit % 8)) & 1 != 0 {
                busy[slot / 8] |= 1 << (slot % 8);
            }
        }
        Some(busy)
    }
}

/// Whether LFH `slot` is busy, in a bitmap [`LfhBitmap::normalise`] has reduced to one bit per
/// slot. `None` when the bitmap does not reach the slot.
pub(crate) fn lfh_bitmap_state(bitmap: &[u8], slot: usize) -> Option<PoolState> {
    let byte = *bitmap.get(slot / 8)?;
    Some(if (byte >> (slot % 8)) & 1 == 0 {
        PoolState::ReusableFree
    } else {
        PoolState::Allocated
    })
}

pub(crate) fn decode_pool_header(
    bytes: &[u8],
    offset: usize,
    layout: PoolHeaderLayout,
) -> Option<PoolHeader> {
    // User Segment Heap blocks have no kernel `_POOL_HEADER`; their shared-decoder adapter is
    // deliberately zero-sized and must not reinterpret payload bytes as header fields or tags.
    if layout.size == 0 {
        return None;
    }
    range(bytes, offset, layout.size)?;
    // PDB field offsets for the two bitfield pairs can both name the containing
    // USHORT. In that representation the second member occupies its high byte.
    let pool_index_lane = usize::from(layout.pool_index == layout.previous_size);
    let pool_type_lane = usize::from(layout.pool_type == layout.block_size);
    let header = PoolHeader {
        previous_size: *bytes.get(offset.checked_add(layout.previous_size)?)?,
        pool_index: *bytes.get(
            offset
                .checked_add(layout.pool_index)?
                .checked_add(pool_index_lane)?,
        )?,
        block_size: *bytes.get(offset.checked_add(layout.block_size)?)?,
        pool_type: *bytes.get(
            offset
                .checked_add(layout.pool_type)?
                .checked_add(pool_type_lane)?,
        )?,
        tag: read_u32(bytes, offset.checked_add(layout.tag)?)?,
    };
    // Zero-sized blocks and impossible pool types are corrupt metadata.
    (header.block_size != 0 && header.pool_type <= 0x7f).then_some(header)
}

/// The low bits of a special-pool page's `Ulong1` that hold the requested byte count.
///
/// Thirteen, not the eight of `_POOL_HEADER.PreviousSize` — which is why a size below 0x100
/// used to read correctly and everything above it wrapped. 0x1fff spans any allocation a page
/// can hold several times over, so nothing a special-pool page can describe truncates.
const SPECIAL_POOL_SIZE_MASK: u32 = 0x1fff;
/// Set in the same word when Verifier is tracking the allocation, which puts eight more bytes
/// of its own between the pool header and where the fill starts.
const SPECIAL_POOL_TRACKED: u32 = 0x4000;

/// What a Driver Verifier special-pool page records about the one allocation it holds.
///
/// Special pool reuses `_POOL_HEADER`'s bytes for its own fields, so the ordinary
/// [`decode_pool_header`] reading of them is meaningless here: `BlockSize`'s byte holds the
/// fill pattern, and the size spans `PreviousSize` *and* the low bits of `PoolIndex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SpecialPoolHeader {
    pub tag: u32,
    /// The byte count the caller asked `ExAllocatePool` for. The block occupies
    /// `next_multiple_of(16)` of that.
    pub requested: u32,
    /// Where the fill starts: past the pool header, and past Verifier's tracking block when
    /// [`SPECIAL_POOL_TRACKED`] says there is one.
    pub header_size: usize,
    /// The byte the unused space either side of the block is filled with.
    ///
    /// Read from the page rather than assumed to be `0xfd`, because that is what the kernel
    /// itself compares against — see [`decode_special_pool_header`].
    pub fill: u8,
}

/// Decodes a special-pool page header the way `nt!ExpFreeHeapSpecialPool` does.
///
/// That function is the authority worth copying: it is handed the block pointer and
/// **bug checks** (`0xc1`, subcode `0x21`) unless the page's own fields place the block exactly
/// where the pointer says it is, so its reading *defines* a well-formed special-pool page.
/// Measured on Server 26100.32995 (`nt` 0x65f57999), where it does, in order:
///
/// ```text
///   movzx edx, word ptr [rbx]        ; the first half of Ulong1
///   and   edx, 1FFFh                 ; ... is the requested size, in thirteen bits
///   lea   r14, [rdx+0Fh]
///   and   r14, 0FFFFFFFFFFFFFFF0h    ; the block occupies that, rounded up to 16
///   cmp   r14, rbp                   ; rbp = 0x1000 - (block & 0xfff): or bug check 0xc1/0x21
///   ...
///   mov   ecx, dword ptr [rbx]
///   lea   r8, [rbx+10h]
///   and   r10d, 4000h                ; tracked by Verifier?
///   je    ...
///   lea   r8, [rbx+18h]              ; ... then its tracking block sits after the header
///   ...
///   mov   al, byte ptr [rbx+2]       ; the fill byte is recorded on the page, not assumed
///   cmp   byte ptr [r8], al          ; and checked from the header's end up to the block
/// ```
///
/// `Ulong1` overlays the bitfields from `PreviousSize` on, and the fill byte occupies
/// `BlockSize`'s, so both are located from the PDB layout rather than from the constant
/// offsets the kernel compiles in.
///
/// `None` means the page does not describe an allocation that could fit in it — an unreadable
/// or garbage page, not a special-pool one.
pub(crate) fn decode_special_pool_header(
    bytes: &[u8],
    offset: usize,
    layout: PoolHeaderLayout,
) -> Option<SpecialPoolHeader> {
    range(bytes, offset, layout.size)?;
    let word = read_u32(bytes, offset.checked_add(layout.previous_size)?)?;
    let requested = word & SPECIAL_POOL_SIZE_MASK;
    // The extra eight bytes are Verifier's, and on x64 `_POOL_HEADER` is 0x10, which is the
    // `[rbx+10h]`/`[rbx+18h]` pair above.
    let header_size = layout.size
        + if word & SPECIAL_POOL_TRACKED != 0 {
            8
        } else {
            0
        };
    let aligned = u64::from(requested).next_multiple_of(16);
    // The kernel's own placement identity, which is the check it bug checks on. A page whose
    // block could not share it with its own header is not a special-pool page we read correctly.
    if requested == 0 || aligned + header_size as u64 > PAGE_SIZE {
        return None;
    }
    Some(SpecialPoolHeader {
        tag: read_u32(bytes, offset.checked_add(layout.tag)?)?,
        requested,
        header_size,
        fill: *bytes.get(offset.checked_add(layout.block_size)?)?,
    })
}

pub(crate) fn decode_rb_root(root: u64, tree_address: u64, encoded: bool) -> Option<u64> {
    decode_rb_root_for(root, tree_address, encoded, false)
}

pub(crate) fn decode_rb_root_for(
    root: u64,
    tree_address: u64,
    encoded: bool,
    user: bool,
) -> Option<u64> {
    // Not masked: a VS free chunk's node is at +0x8 of a 16-aligned header, so a 16-byte mask
    // moves a VS tree's root onto the chunk's encoded `Sizes` word.
    let pointer = if encoded { root ^ tree_address } else { root };
    (pointer == 0
        || if user {
            is_user_pointer(pointer)
        } else {
            is_kernel_pointer(pointer)
        })
    .then_some(pointer)
}

/// The first entry of a list, from the `Region` word of an x64 or ARM64 `_SLIST_HEADER`.
///
/// `NextEntry` is the word's top 60 bits, and they are the top 60 bits of the entry's address
/// **where they stand**: an entry is sixteen-byte aligned, so the four bits below are `Reserved`
/// and clearing them leaves the address. Shifting the field down, as one would an ordinary
/// bit-field, names an address nothing is mapped at. This did, so no freed-chunk list was ever
/// followed past its head.
pub(crate) fn decode_slist_header_next(region: u64) -> u64 {
    region & !0xf
}

/// Decode the two packed words in `_HEAP_LARGE_ALLOC_DATA`.
///
/// `VirtualAddress` shares its low 16 bits with `UnusedBytes`, while
/// `AllocatedPages` occupies bits 12..63 of its containing word.
pub(crate) fn decode_large_allocation(
    virtual_address_field: u64,
    allocated_pages_field: u64,
) -> Option<(u64, u64)> {
    decode_large_allocation_for(virtual_address_field, allocated_pages_field, false)
}

pub(crate) fn decode_large_allocation_for(
    virtual_address_field: u64,
    allocated_pages_field: u64,
    user: bool,
) -> Option<(u64, u64)> {
    let virtual_address = virtual_address_field & !0xffff;
    let allocated_pages = allocated_pages_field >> 12;
    (virtual_address != 0
        && if user {
            is_user_pointer(virtual_address)
        } else {
            is_kernel_pointer(virtual_address)
        }
        && allocated_pages != 0)
        .then_some((virtual_address, allocated_pages))
}

/// Recover the exact request encoded in the low sixteen bits of the large-allocation address
/// word. Callers must pass `validated_alias` only when the selected PDB reports `UnusedBytes`
/// at the same offset as `VirtualAddress`.
pub(crate) fn decode_large_requested_size(
    virtual_address_field: u64,
    allocated_bytes: u64,
    validated_alias: bool,
) -> Option<u64> {
    if !validated_alias {
        return None;
    }
    let unused = virtual_address_field & 0xffff;
    allocated_bytes.checked_sub(unused)
}

/// The largest chunk a `_POOL_HEADER` can describe, its own sixteen bytes included.
///
/// `BlockSize` is **eight bits**, in sixteen-byte units — `dt nt!_POOL_HEADER` on x64 26100.33438,
/// `+0x002 BlockSize : Pos 0, 8 Bits` — so the largest it can encode is `0xff * 16`. An allocation
/// that needs a whole page therefore cannot carry a header at all: 4080 bytes of payload plus the
/// header is exactly 4096, and one byte more has nowhere to record its own length.
///
/// That is *why* `nt` keeps such an allocation in `nt!PoolBigPageTable` instead, and it makes the
/// question "does this chunk have a header?" answerable from its size rather than from where it
/// came from — which matters, because the two allocators that produce them are indistinguishable
/// by their page range descriptors. It also matches the table: every one of the 7,639 live entries
/// on a 26100 guest (2026-09-24) recorded `NumberOfBytes` of `0x1000` or more, and none fewer.
pub(crate) const MAX_POOL_HEADER_CHUNK: u64 = 0xff * 16;

pub(crate) fn is_kernel_pointer(pointer: u64) -> bool {
    pointer == 0 || pointer >= 0xffff_8000_0000_0000
}

pub(crate) fn is_user_pointer(pointer: u64) -> bool {
    (0x1_0000..0x0000_8000_0000_0000).contains(&pointer)
}

pub(crate) fn big_page_hash(address: u64, table_size: usize) -> Option<usize> {
    if !table_size.is_power_of_two() {
        None
    } else {
        // The allocator does *not* truncate the page number: it shifts the whole pointer and
        // multiplies 64 bits wide. Measured 2026-09-23 in `nt!ExpRemoveTagForBigPages`, which
        // is the lookup this mirrors — `shr rax,0Ch` / `imul rcx,rax,9E5Fh` / `shr rdx,20h` /
        // `xor edx,ecx` / `and edx,eax` (x64 26100.32995) — and identically in ARM64 26100's
        // `nt!ExpAddTagForBigPages`: `lsr x9,x21,#0xC` / `mul x8,x9,x8` /
        // `eor x25,x8,x8,lsr #0x20`. This read `(address >> 12) as u32` until then, which
        // agrees on the low 32 bits of the product and so on nothing that survives the fold:
        // the two indices differed for every kernel address tried, because a kernel page
        // number never fits in 32 bits. That matters rather than merely costing probes,
        // because the probe stops at the first empty entry.
        let mut hash = (address >> 12).wrapping_mul(0x9e5f);
        hash ^= hash >> 32;
        Some(hash as usize & (table_size - 1))
    }
}

pub(crate) fn display_tag(tag: u32) -> String {
    tag.to_le_bytes()
        .into_iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '.'
            }
        })
        .collect()
}

/// Whether [`display_tag`]'s rendering of `tag` identifies it.
///
/// It does not whenever a `.` appears, and that is not only the unprintable case: `.` is itself
/// `ascii_graphic`, so a tag whose bytes really are `.` renders identically to one nothing can
/// print. A caller holding `....` cannot tell which of 2^32 tags it came from, so the rendering
/// is a label and [`raw_tag_hex`] is the identifier.
pub fn display_is_ambiguous(tag: u32) -> bool {
    tag.to_le_bytes()
        .iter()
        .any(|&byte| byte == b'.' || !(byte.is_ascii_graphic() || byte == b' '))
}

/// The tag's four bytes as hex, **in memory order**: `0x` then two digits per byte.
///
/// Memory order rather than the `u32`'s numeric order, so this reads in the same direction as
/// [`display_tag`] and as the debugger's own output — `Tgsm` is `0x5467736d`, not `0x6d736754`.
/// The two forms are the same fact, and `parse_tag` takes either.
pub fn raw_tag_hex(tag: u32) -> String {
    let [a, b, c, d] = tag.to_le_bytes();
    format!("0x{a:02x}{b:02x}{c:02x}{d:02x}")
}

/// Whether [`display_tag`]'s rendering can be handed back and name the same tag again.
///
/// Two separate ways it cannot, and collapsing them would get the reason wrong:
///
/// * it does not identify the tag at all — [`display_is_ambiguous`];
/// * it identifies it but cannot survive the trip. `!dbgscope.poolmap` splits its arguments on
///   whitespace, so a tag with a leading or embedded space — raw bytes `A BC` — comes back as the
///   tag `A` with `BC` left over as a stray argument, and an all-space tag comes back as no
///   argument at all. Only a nonempty run of non-space bytes followed by nothing but spaces
///   survives, which is exactly the shape [`parse_tag`] rebuilds when it pads a short tag out to
///   four bytes: `Ntf ` round-trips, `A BC` does not.
pub fn display_round_trips(tag: u32) -> bool {
    if display_is_ambiguous(tag) {
        return false;
    }
    let bytes = tag.to_le_bytes();
    let leading = bytes.iter().take_while(|&&byte| byte != b' ').count();
    leading > 0 && bytes[leading..].iter().all(|&byte| byte == b' ')
}

/// How a tag should be shown to someone who might hand it back.
///
/// [`display_tag`] where that survives the round trip, [`raw_tag_hex`] where it does not. Every
/// place that prints a tag for a human should go through this rather than reaching for
/// `display_tag`: printing a rendering that cannot be queried is what made `....` an unusable
/// answer, and having one rule here is what stops the extension's output and a programmatic
/// host's from disagreeing about the same chunk.
pub fn tag_label(tag: u32) -> String {
    if display_round_trips(tag) {
        display_tag(tag)
    } else {
        raw_tag_hex(tag)
    }
}

/// The **raw form alone**: `0x` and exactly eight hex digits, the four bytes in memory order.
///
/// Public because a caller that treats the two forms differently — explaining that a *rendering*
/// found nothing, say — has to ask exactly the question [`parse_tag`] asks, and a `0x` prefix is
/// not that question. `0x2e` is four printable bytes and a perfectly ordinary tag; so is `0x..`,
/// which is *ambiguous* and needs that explaining rather than being waved through as raw. Sharing
/// this predicate is what keeps the two from disagreeing about which inputs are which.
pub fn parse_raw_tag(text: &str) -> Option<u32> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .filter(|digits| digits.len() == 8 && digits.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let mut raw = [0u8; 4];
    for (byte, pair) in raw.iter_mut().zip(digits.as_bytes().as_chunks::<2>().0) {
        // Each pair is two verified hex digits, so this cannot fail.
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(u32::from_le_bytes(raw))
}

/// A tag from either form: the four displayed bytes, or [`raw_tag_hex`]'s `0x` + 8 hex digits.
///
/// The two cannot collide, which is what makes accepting both safe rather than a guess: the raw
/// form is exactly 10 characters and a displayed tag is at most 4, so a string that parses as one
/// can never be the other. `"0x2e"` stays the literal four-byte tag it has always been.
///
/// The raw form exists because the displayed one is lossy (see [`display_is_ambiguous`]) and
/// because this parser only ever accepted ASCII: before it, a tag with a byte outside ASCII could
/// not be named at all, so the pool's heaviest tag could be one no query could ask for.
pub fn parse_tag(text: &str) -> Option<u32> {
    if let Some(raw) = parse_raw_tag(text) {
        return Some(raw);
    }
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 4 || !bytes.iter().all(u8::is_ascii) {
        return None;
    }
    let mut raw = [b' '; 4];
    raw[..bytes.len()].copy_from_slice(bytes);
    Some(u32::from_le_bytes(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pool_decoder_bounds_and_shifted_offsets() {
        assert_eq!(read_u32(&[0, 1, 2, 3, 4], 1), Some(0x0403_0201));
        assert_eq!(read_u64(&[0; 7], 0), None);
        let first = decode_descriptor(0x0200_0020).unwrap();
        assert_eq!(first.unit_size, 0x20);
        assert!(first.first);
        assert!(!first.allocated());
        let interior = decode_descriptor(0x0100_0020).unwrap();
        assert!(
            !interior.first,
            "0x01 marks a unit in use, not a range start"
        );
        assert!(interior.allocated());
        assert_eq!(decode_descriptor(0), None);
        let mut descriptor = [0u8; 12];
        descriptor[7] = 0x20;
        descriptor[3] = DESCRIPTOR_FLAG_FIRST;
        assert_eq!(
            decode_descriptor_at(&descriptor, 2, 10, 5, 1),
            Some(Descriptor {
                unit_size: 0x20,
                flags: DESCRIPTOR_FLAG_FIRST,
                first: true
            })
        );
        let mut wide_descriptor = [0u8; 16];
        wide_descriptor[5..8].copy_from_slice(&[0x56, 0x34, 0x12]);
        wide_descriptor[2] = DESCRIPTOR_FLAG_FIRST;
        assert_eq!(
            decode_descriptor_at(&wide_descriptor, 0, 8, 5, 2)
                .unwrap()
                .unit_size,
            0x12_3456
        );
        assert_eq!(decode_descriptor_at(&wide_descriptor, 12, 8, 5, 2), None);
        let decoded = decode_vs_sizes((4u64 << 16) ^ 0x1234 ^ 0x55, 0x1234, 0x55);
        assert_eq!(decoded.size, 4);
        assert!(!decoded.allocated);
        let lfh_key = 0xa5c3_0010;
        let subsegment = 0x7000;
        let decoded_offsets = u32::from(0x30u16) | (u32::from(0x248u16) << 16);
        let encoded_offsets = decoded_offsets ^ lfh_key ^ (subsegment >> 12) as u32;
        assert_eq!(
            decode_lfh_offsets(encoded_offsets, subsegment, lfh_key),
            (0x30, 0x248)
        );
        // The kernel walker's reading, which normalising must leave exactly as it was.
        let lfh_bitmap = LfhBitmap::ContiguousBits
            .normalise(&[0b0000_1010, 0, 0, 0, 0, 0, 0, 0], 4)
            .expect("one word covers four contiguous bits");
        assert_eq!(
            lfh_bitmap_state(&lfh_bitmap, 0),
            Some(PoolState::ReusableFree)
        );
        assert_eq!(lfh_bitmap_state(&lfh_bitmap, 1), Some(PoolState::Allocated));
        assert_eq!(
            lfh_bitmap_state(&lfh_bitmap, 2),
            Some(PoolState::ReusableFree)
        );
        assert_eq!(lfh_bitmap_state(&lfh_bitmap, 3), Some(PoolState::Allocated));
        assert_eq!(lfh_bitmap_state(&[], 0), None);
        // A read that stops short of a slot's bit is not silently treated as free.
        assert_eq!(LfhBitmap::ContiguousBits.normalise(&[0xff], 9), None);

        let mut shifted = [0u8; 24];
        shifted[7..11].copy_from_slice(&[2, 3, 4, 1]);
        shifted[15..19].copy_from_slice(b"TAG!");
        let layout = PoolHeaderLayout {
            size: 16,
            previous_size: 0,
            pool_index: 1,
            block_size: 2,
            pool_type: 3,
            tag: 8,
        };
        let header = decode_pool_header(&shifted, 7, layout).unwrap();
        assert_eq!(header.previous_size, 2);
        assert_eq!(header.pool_index, 3);
        assert_eq!(header.block_size, 4);
        assert_eq!(header.tag, u32::from_le_bytes(*b"TAG!"));

        let packed_layout = PoolHeaderLayout {
            size: 8,
            previous_size: 0,
            pool_index: 0,
            block_size: 2,
            pool_type: 2,
            tag: 4,
        };
        assert_eq!(
            decode_pool_header(&[2, 3, 4, 1, b'P', b'A', b'C', b'K'], 0, packed_layout)
                .unwrap()
                .pool_index,
            3
        );

        let no_pool_header = PoolHeaderLayout {
            size: 0,
            previous_size: 0,
            pool_index: 0,
            block_size: 0,
            pool_type: 0,
            tag: 0,
        };
        assert_eq!(decode_pool_header(b"DATA", 0, no_pool_header), None);
    }

    /// The flag combinations the kernel itself dispatches on, as read out of `nt` on Server
    /// 26100: `0x0b` reaches the LFH free path, exactly `0x0f` reaches `RtlpHpVsContextFree`,
    /// and `flags & 3 == 3` on its own is a plain page-range allocation. Reading the low bit
    /// as "LFH" made the last two cases parse as LFH subsegments and vanish.
    #[test]
    fn test_range_flags_name_the_allocator_that_owns_the_range() {
        const ALLOCATED: u8 = DESCRIPTOR_FLAG_ALLOCATED | DESCRIPTOR_FLAG_FIRST;
        assert_eq!(
            descriptor_backend(ALLOCATED | DESCRIPTOR_FLAG_SUBSEGMENT),
            PoolBackend::Lfh
        );
        assert_eq!(
            descriptor_backend(ALLOCATED | DESCRIPTOR_FLAG_SUBSEGMENT | DESCRIPTOR_FLAG_VS),
            PoolBackend::Vs
        );
        assert_eq!(descriptor_backend(ALLOCATED), PoolBackend::Segment);
        // Verifier special pool: an ordinary allocated page range, told apart by its heap.
        assert_eq!(descriptor_backend(0x03), PoolBackend::Segment);
        // An interior unit of an allocated range, and a free range: neither is a subsegment.
        assert_eq!(
            descriptor_backend(DESCRIPTOR_FLAG_ALLOCATED),
            PoolBackend::Segment
        );
        assert_eq!(
            descriptor_backend(DESCRIPTOR_FLAG_FIRST),
            PoolBackend::Segment
        );
    }

    /// `ntdll`'s block bitmap, read the way `ntdll` reads it, gives the blocks `HeapWalk` does.
    ///
    /// The bytes are a live subsegment's, measured 2026-09-23 on ARM64 26100.1: 62 blocks of
    /// 0x40, sixteen of them busy by `HeapWalk`. The first word's low half is those sixteen
    /// and its high half repeats them (every block was a 0x20 request, so every busy block has
    /// unused bytes); the second word's low half marks slots 62 and 63, which are past
    /// `BlockCount`. Read `nt`'s way it gives thirty busy blocks: the sixteen real ones and the
    /// fourteen of the unused-bytes half that fall below `BlockCount`, read as blocks 32 to 61.
    /// So the two arrangements are not interchangeable in either direction, which is why the
    /// choice is made from the allocator the schema came from rather than from the build.
    #[test]
    fn test_ntdlls_block_bitmap_splits_each_word_into_busy_and_unused_halves() {
        let measured = [
            0x97, 0x0e, 0x0a, 0xf6, 0x97, 0x0e, 0x0a, 0xf6, 0x00, 0x00, 0x00, 0xc0, 0, 0, 0, 0,
        ];
        let heap_walk_busy = [0, 1, 2, 4, 7, 9, 10, 11, 17, 19, 25, 26, 28, 29, 30, 31];
        let busy = |layout: LfhBitmap| {
            let normalised = layout
                .normalise(&measured, 62)
                .expect("sixteen bytes cover 62 blocks in either arrangement");
            (0..62)
                .filter(|&slot| lfh_bitmap_state(&normalised, slot) == Some(PoolState::Allocated))
                .collect::<Vec<_>>()
        };

        assert_eq!(LfhBitmap::SplitWord.bytes_for(62), measured.len());
        assert_eq!(busy(LfhBitmap::SplitWord), heap_walk_busy);
        assert_ne!(busy(LfhBitmap::ContiguousBits), heap_walk_busy);
        // The unused-bytes half is not a second copy of the busy one in general, so it must
        // never be read as busy: a block with no unused bytes is busy with its high bit clear,
        // and a block past `BlockCount` is marked busy in the low half only.
        let low_half_only = [0x01, 0, 0, 0, 0x02, 0, 0, 0];
        assert_eq!(
            LfhBitmap::SplitWord.normalise(&low_half_only, 2),
            Some(vec![0b01])
        );
        // A 33rd block starts the second word, not the fifth byte of the first.
        let second_word = [
            0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0x01, 0, 0, 0, 0, 0, 0, 0,
        ];
        let normalised = LfhBitmap::SplitWord.normalise(&second_word, 33).unwrap();
        assert_eq!(
            lfh_bitmap_state(&normalised, 0),
            Some(PoolState::ReusableFree)
        );
        assert_eq!(
            lfh_bitmap_state(&normalised, 32),
            Some(PoolState::Allocated)
        );
        assert_eq!(LfhBitmap::SplitWord.normalise(&second_word[..8], 33), None);
    }

    /// `nt`'s block bitmap is one bit per block, and `nt`'s own arithmetic says which bit.
    ///
    /// The fixture is built the way `nt!RtlpHpLfhBlockBitmapInitialize` builds one — words
    /// zeroed, the top `(-n) & 63` bits of the last word set as padding — with literal bytes
    /// rather than by calling the code under test, so the test can fail if
    /// [`LfhBitmap::ContiguousBits`] moves. `n` is `BlockCount + WitheldBlockCount` = 74 + 2,
    /// so the bitmap is two words and the padding is the top `(-76) & 63` = 52 bits of the
    /// second.
    ///
    /// The two withheld slots are 25 and 50, where `SetWitheldBlocks` puts them for 0xa0-byte
    /// slots starting 0x50 into a three-page range: it marks the slot across each page boundary,
    /// not a run at the end. So slots 74 and 75, past `BlockCount`, are blocks.
    ///
    /// The oracle is `nt!RtlpHpLfhSubsegmentCountAllocatedBlocks`: popcount every whole word,
    /// subtract that padding, subtract `WitheldBlockCount`. Nothing in this test computes the
    /// busy slots the way the walker does, so agreeing is evidence rather than a tautology.
    #[test]
    fn test_nts_block_bitmap_is_one_bit_per_block_sixty_four_to_a_word() {
        const BLOCK_COUNT: usize = 74;
        const WITHELD: usize = 2;
        const SLOTS: usize = BLOCK_COUNT + WITHELD;
        // Word 0: blocks 0, 3 and 63 busy, and slots 25 and 50 withheld, which
        // `SetWitheldBlocks` marks busy like any other. Word 1: blocks 64 and 75 busy, and bits
        // 76..127 set as `Initialize`'s padding.
        let word0: u64 = (1 << 0) | (1 << 3) | (1 << 25) | (1 << 50) | (1 << 63);
        let word1: u64 = (1 << (64 - 64)) | (1 << (75 - 64)) | (!0u64 << (76 - 64));
        let mut measured = [0u8; 16];
        measured[..8].copy_from_slice(&word0.to_le_bytes());
        measured[8..].copy_from_slice(&word1.to_le_bytes());

        // Two words cover 76 slots, and the walker reads exactly them.
        assert_eq!(LfhBitmap::ContiguousBits.bytes_for(SLOTS), 16);
        let normalised = LfhBitmap::ContiguousBits
            .normalise(&measured, SLOTS)
            .expect("two words cover seventy-six slots");
        let busy = (0..SLOTS)
            .filter(|&slot| lfh_bitmap_state(&normalised, slot) == Some(PoolState::Allocated))
            .collect::<Vec<_>>();
        assert_eq!(busy, vec![0, 3, 25, 50, 63, 64, 75]);

        // `nt`'s own count, over the whole bitmap, reached independently of `normalise`.
        let popcount: u32 = measured
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_le_bytes(*word).count_ones())
            .sum();
        let padding = (SLOTS as u32).wrapping_neg() & 63;
        assert_eq!(padding, 52);
        let blocks = busy.iter().filter(|slot| ![25, 50].contains(slot));
        assert_eq!((popcount - padding) as usize - WITHELD, blocks.count());

        // Bit `slot`, not bit `2 * slot`: block 3 must not read as block 1's neighbour. This is
        // the mutation the arrangement is for, so pin it rather than trusting the list above.
        assert_eq!(
            lfh_bitmap_state(&normalised, 1),
            Some(PoolState::ReusableFree)
        );
        assert_eq!(lfh_bitmap_state(&normalised, 3), Some(PoolState::Allocated));
        // Block 64 is bit 0 of the second word, not the ninth byte of the first.
        assert_eq!(
            lfh_bitmap_state(&normalised, 64),
            Some(PoolState::Allocated)
        );
        assert_eq!(
            lfh_bitmap_state(&normalised, 65),
            Some(PoolState::ReusableFree)
        );
        // A bitmap one word short of the slots claimed is refused, not padded with frees.
        assert_eq!(
            LfhBitmap::ContiguousBits.normalise(&measured[..8], SLOTS),
            None
        );
    }

    /// Every rejection has to name the check it failed and carry the values that failed it.
    /// A walk against a live 26100 kernel rejected 5.5k subsegments as one undifferentiated
    /// "implausible", which cannot distinguish a header rewritten under us from a field we
    /// decode wrongly — the whole point of glslang/dbgscope#90.
    #[test]
    fn test_lfh_rejections_name_their_predicate_and_carry_their_values() {
        let subsegment = 0xffff_8c8f_0d60_2000;
        let lfh_key = 0xa5c3_1357u32;
        let encode = |block_size: u16, first: u16| {
            (u32::from(block_size) | (u32::from(first) << 16)) ^ lfh_key ^ (subsegment >> 12) as u32
        };
        let decode = |encoded, blocks, region_size| {
            decode_lfh_subsegment(encoded, subsegment, lfh_key, blocks, 0, region_size)
        };

        assert_eq!(
            decode(encode(0x70, 0x40), 0x24, 0x1000),
            Ok(LfhSubsegment {
                block_size: 0x70,
                first: 0x40,
                slots: 0x24,
                withholds: false,
            })
        );
        // The kernel divides the range exactly, so a header that fills it is not suspicious.
        assert!(decode(encode(0x40, 0x40), 0x3f, 0x1000).is_ok());

        // What has to fit is every slot, the withheld ones too: 76 of 0xa0 bytes from 0x50 end at
        // 0x2fd0. A range that holds the 74 blocks and not the slots is a header misread.
        let withholding = |region_size| {
            decode_lfh_subsegment(encode(0xa0, 0x50), subsegment, lfh_key, 74, 2, region_size)
        };
        assert_eq!(
            withholding(0x3000),
            Ok(LfhSubsegment {
                block_size: 0xa0,
                first: 0x50,
                slots: 76,
                withholds: true,
            })
        );
        assert_eq!(
            withholding(0x2f00).unwrap_err().reason,
            "the blocks overrun the range"
        );

        let reasons = |cases: &[(u32, usize, usize)]| {
            cases
                .iter()
                .map(|&(encoded, blocks, region_size)| {
                    decode(encoded, blocks, region_size).unwrap_err().reason
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            reasons(&[
                (0, 0, 0x1000),
                (encode(0x70, 0x40), 0, 0x1000),
                (encode(4, 0x40), 0x24, 0x1000),
                (encode(0x70, 0x2000), 0x24, 0x1000),
                (encode(0x70, 0x40), 0x100, 0x1000),
            ]),
            [
                "header is not initialised",
                "block count is zero",
                "block size is below the eight byte minimum",
                "first block offset is past the end of the range",
                "the blocks overrun the range",
            ]
        );

        let rejection = decode(encode(0x70, 0x40), 0x100, 0x1000).unwrap_err();
        let message = rejection.to_string();
        assert!(
            message.contains("0x70") && message.contains("256") && message.contains("0x40"),
            "a rejection has to show what it decoded: {message}"
        );
        assert!(
            message.contains(&format!("{:#010x}", rejection.encoded)),
            "and the raw word, so it can be re-decoded without another walk: {message}"
        );
    }

    /// Windows 26100 dropped the constant from the page-segment signature mix. Both forms
    /// must authenticate, or the walk rejects every segment on one build family or the
    /// other and reports an empty pool instead of an error.
    #[test]
    fn test_page_segment_signature_accepts_both_build_families() {
        let segment = 0xffff_8c8f_0d60_0000;
        let context = 0xffff_8c8f_0d10_0140;
        let heap_key = 0x44c4_da45_347b_5d48;
        let mixed = segment ^ context ^ heap_key;

        // Pre-26100: the constant is folded in.
        assert!(valid_page_segment_signature(
            mixed ^ PAGE_SEGMENT_SIGNATURE,
            segment,
            context,
            heap_key
        ));
        // 26100: it is not. These are the real values read off Server 26100.32995.
        assert_eq!(mixed, 0x44c4_da45_340b_5c08);
        assert!(valid_page_segment_signature(
            mixed, segment, context, heap_key
        ));
        // Anything else is still rejected.
        assert!(!valid_page_segment_signature(
            mixed ^ 1,
            segment,
            context,
            heap_key
        ));
    }

    /// Every tag can be named, and naming it is what `display_tag` alone cannot do.
    ///
    /// The round trip is the whole point: a census renders a tag, a caller hands the rendering
    /// back, and the query must find the same tag. Over the displayed form that holds only while
    /// every byte is printable, so the raw form has to hold over all 2^32 — checked here on the
    /// byte patterns that break the displayed one, plus an exhaustive sweep of one byte position.
    #[test]
    fn test_raw_tag_round_trips_where_the_displayed_one_cannot() {
        // Memory order, so the hex reads in the same direction as the rendering.
        assert_eq!(raw_tag_hex(u32::from_le_bytes(*b"Tgsm")), "0x5467736d");
        assert_eq!(parse_tag("0x5467736d"), Some(u32::from_le_bytes(*b"Tgsm")));
        assert_eq!(parse_tag("0X5467736D"), Some(u32::from_le_bytes(*b"Tgsm")));

        // The collision the raw form exists for: an unprintable tag and a literal `....` render
        // identically, and `parse_tag` on that rendering silently returns the *other* one.
        let binary = u32::from_le_bytes([0x00, 0x01, 0x80, 0xff]);
        let dots = u32::from_le_bytes(*b"....");
        assert_eq!(display_tag(binary), display_tag(dots));
        assert_ne!(binary, dots);
        assert_eq!(parse_tag(&display_tag(binary)), Some(dots));
        assert_eq!(parse_tag(&raw_tag_hex(binary)), Some(binary));
        assert!(display_is_ambiguous(binary));
        assert!(display_is_ambiguous(dots), "a literal `.` is ambiguous too");
        assert!(!display_is_ambiguous(u32::from_le_bytes(*b"Tgsm")));
        assert!(!display_is_ambiguous(u32::from_le_bytes(*b"Ntf ")));

        // What every output site shows: the printed form where it identifies the tag, the raw
        // bytes where it does not — and never two different tags under one label.
        assert_eq!(tag_label(u32::from_le_bytes(*b"Tgsm")), "Tgsm");
        assert_eq!(tag_label(u32::from_le_bytes(*b"Ntf ")), "Ntf ");
        assert_eq!(tag_label(binary), "0x000180ff");
        assert_eq!(tag_label(dots), "0x2e2e2e2e");
        assert_ne!(tag_label(binary), tag_label(dots));
        // And whatever it shows can be handed straight back.
        assert_eq!(parse_tag(&tag_label(binary)), Some(binary));
        assert_eq!(
            parse_tag(&tag_label(u32::from_le_bytes(*b"Tgsm"))),
            Some(u32::from_le_bytes(*b"Tgsm"))
        );
    }

    /// A rendering can identify a tag and still not survive being handed back.
    ///
    /// The extension splits its arguments on whitespace, so a space that is not trailing padding
    /// breaks the round trip even though nothing about the rendering is ambiguous. These labels
    /// have to be the raw form for a different reason than `....` does.
    #[test]
    fn test_a_space_that_is_not_padding_costs_the_printed_form() {
        let trailing = u32::from_le_bytes(*b"Ntf ");
        let embedded = u32::from_le_bytes(*b"A BC");
        let leading = u32::from_le_bytes(*b" ABC");
        let blank = u32::from_le_bytes(*b"    ");

        // None of these is ambiguous -- each rendering names exactly one tag.
        for tag in [trailing, embedded, leading, blank] {
            assert!(!display_is_ambiguous(tag), "{}", display_tag(tag));
        }

        // Padding is the shape `parse_tag` rebuilds, so it alone survives.
        assert!(display_round_trips(trailing));
        assert_eq!(tag_label(trailing), "Ntf ");
        assert_eq!(parse_tag("Ntf"), Some(trailing), "the split drops padding");

        for tag in [embedded, leading, blank] {
            assert!(
                !display_round_trips(tag),
                "`{}` cannot come back through a whitespace split",
                display_tag(tag)
            );
            assert_eq!(tag_label(tag), raw_tag_hex(tag));
            assert_eq!(parse_tag(&tag_label(tag)), Some(tag));
        }
    }

    /// A `0x` prefix is not the raw form, and the difference decides who gets an explanation.
    #[test]
    fn test_only_the_complete_raw_form_counts_as_raw() {
        assert_eq!(parse_raw_tag("0x000180ff"), Some(0xff80_0100));
        assert_eq!(parse_raw_tag("0X000180FF"), Some(0xff80_0100));

        // Ordinary four-byte tags that merely start with `0x`. The second is ambiguous, and a
        // caller treating a `0x` prefix as proof of rawness would skip explaining it.
        assert_eq!(parse_raw_tag("0x2e"), None);
        assert_eq!(parse_raw_tag("0x.."), None);
        assert_eq!(parse_tag("0x.."), Some(u32::from_le_bytes(*b"0x..")));
        assert!(display_is_ambiguous(u32::from_le_bytes(*b"0x..")));

        assert_eq!(parse_raw_tag("0x5467736"), None, "nine characters");
        assert_eq!(parse_raw_tag("0xzzzzzzzz"), None, "not hex");
        assert_eq!(parse_raw_tag("5467736d"), None, "no prefix");
    }

    #[test]
    fn test_the_two_tag_forms_cannot_collide() {
        // A displayed tag is at most 4 characters and the raw form is exactly 10, so the two
        // can never collide -- `0x2e` stays the four-byte tag it has always been.
        assert_eq!(parse_tag("0x2e"), Some(u32::from_le_bytes(*b"0x2e")));
        assert_eq!(parse_tag("0x5467736"), None, "9 characters is neither form");
        assert_eq!(parse_tag("0xzzzzzzzz"), None, "not hex digits");
        assert_eq!(parse_tag(""), None);

        for byte in 0..=u8::MAX {
            let tag = u32::from_le_bytes([b'A', byte, b'C', b'D']);
            assert_eq!(
                parse_tag(&raw_tag_hex(tag)),
                Some(tag),
                "raw form must round-trip byte {byte:#04x}"
            );
        }
    }

    #[test]
    fn test_pool_tag_and_allocator_algorithms() {
        let tag = parse_tag("AB").unwrap();
        assert_eq!(tag.to_le_bytes(), *b"AB  ");
        assert_eq!(display_tag(u32::from_le_bytes(*b"A\0C ")), "A.C ");
        assert!(valid_vs_signature(VS_SIGNATURE));
        let segment = 0xffff_8000_1234_0000;
        let context = 0xffff_8000_1000_0000;
        let heap_key = 0x55aa_1234_9876_0000;
        let signature = segment ^ context ^ heap_key ^ PAGE_SEGMENT_SIGNATURE;
        assert!(valid_page_segment_signature(
            signature, segment, context, heap_key
        ));
        assert!(!valid_page_segment_signature(
            signature,
            segment,
            context,
            0xffff_8000_0100_0000
        ));
        assert!(valid_descriptor_tree_signature(DESCRIPTOR_TREE_SIGNATURE));
        assert_eq!(big_page_hash(0, 0), None);
        assert_eq!(big_page_hash(0x9000, 3), None);
        // Literals, not the formula recomputed: this assertion used to build `expected` the
        // same truncating way `big_page_hash` did, so it agreed with the bug instead of
        // catching it. These indices are `nt`'s, worked out by hand from
        // `nt!ExpRemoveTagForBigPages` — full 64-bit page number, 64-bit multiply, fold the
        // high half down, mask. A kernel page number does not fit in 32 bits, so truncating it
        // gives 0x9b and 0xe1d here instead.
        assert_eq!(big_page_hash(0xffff_8000_1234_5000, 0x100), Some(0x93));
        assert_eq!(big_page_hash(0xffff_9982_2800_0000, 0x1000), Some(0x984));
        // A page number that does fit in 32 bits is unaffected, which is why every user-mode
        // fixture kept passing.
        assert_eq!(big_page_hash(0x9000, 0x100), Some(0x57));
        let tree = 0xffff_8000_0001_0000;
        let root = 0xffff_8000_0002_0000;
        assert_eq!(decode_rb_root(root, tree, false), Some(root));
        assert_eq!(decode_rb_root(root ^ tree, tree, true), Some(root));
        assert_eq!(decode_rb_root(tree, tree, true), Some(0));
        // A VS delay-free list's `Region` as a 26100.10248 kernel had it, and its first chunk is
        // at this address less the chunk header. The low four bits are `Reserved`.
        let region = 0xffff_8a84_4d3c_bc40;
        assert_eq!(decode_slist_header_next(region), region);
        assert_eq!(decode_slist_header_next(region | 0xf), region);
        assert_eq!(
            decode_large_allocation(root | 0x1234, (0x2345u64 << 12) | 0xabc),
            Some((root, 0x2345))
        );
        assert_eq!(
            decode_large_requested_size(root | 0x1234, 0x20_000, true),
            Some(0x1_edcc)
        );
        assert_eq!(
            decode_large_requested_size(root | 0x1234, 0x20_000, false),
            None,
            "without a PDB-validated alias capacity must not be presented as an exact request"
        );
        assert_eq!(
            decode_large_requested_size(root | 0xffff, 0x1000, true),
            None
        );
    }
}
