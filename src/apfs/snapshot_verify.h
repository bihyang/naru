#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "apfs/container.h"

namespace apfs {

struct SnapshotVerifyReport {
  size_t snapshots = 0;
  size_t states = 0;
  size_t omap_blocks = 0;
  size_t omap_mapped_blocks = 0;
  // Every non-deleted OMAP mapping target that the bitmap marks free.
  size_t omap_free_mappings = 0;
  size_t omap_resolutions = 0;
  size_t metadata_blocks = 0;
  size_t data_blocks = 0;
  size_t spaceman_blocks = 0;
  size_t omap_intervals = 0;
  size_t snapshot_index_mismatches = 0;
  // Active (state-xid) OMAP intervals that the bitmap marks free.
  size_t omap_to_free = 0;
  // Distinct active OMAP targets or metadata/data claims sharing a block.
  size_t double_allocations = 0;
  // Any block reachable from a retained state or verifier metadata marked free.
  size_t reachable_free = 0;
  size_t extentref_records = 0;
  size_t extentref_mismatches = 0;
  size_t extentref_owner_mismatches = 0;
  size_t extentref_refcount_mismatches = 0;
  size_t extentref_chain_mismatches = 0;
  uint64_t live_extentref_root = 0;
  size_t live_extentref_records = 0;
  std::vector<uint64_t> snapshot_extentref_roots;
  uint64_t fq_main_queued = 0;
  uint64_t fq_main_reachable = 0;
  uint64_t fq_main_unreachable = 0;
  bool bitmap_match = false;
  bool queue_match = false;
  bool fq_reachability_match = false;
};

SnapshotVerifyReport VerifySnapshotReachability(
    Container& c, const CheckpointInfo& cp, uint32_t fs_index = 0,
    const std::string& password = {});

}  // namespace apfs
