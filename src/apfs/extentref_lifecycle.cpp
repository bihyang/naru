#include "apfs/extentref_lifecycle.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <map>
#include <stdexcept>

#include "apfs/types.h"

namespace apfs {
namespace {

using Runs = std::map<uint64_t, ExtentOwnership>;

uint64_t End(uint64_t start, uint64_t len) {
  if (!len || start > UINT64_MAX - len)
    throw std::runtime_error("extentref ownership 범위가 잘못됨");
  return start + len;
}

Runs LoadRuns(const std::vector<ExtentOwnership>& input) {
  Runs runs;
  uint64_t previous_end = 0;
  bool first = true;
  for (const auto& run : input) {
    const uint64_t end = End(run.start, run.len);
    if (!run.owner || run.refcnt <= 0 || run.refcnt > INT32_MAX)
      throw std::runtime_error("extentref ownership owner/refcount가 잘못됨");
    if (!first && run.start < previous_end)
      throw std::runtime_error("extentref ownership 범위가 겹침");
    if (!runs.emplace(run.start, run).second)
      throw std::runtime_error("extentref ownership 시작 주소가 중복됨");
    previous_end = end;
    first = false;
  }
  return runs;
}

void Split(Runs& runs, uint64_t point) {
  auto it = runs.upper_bound(point);
  if (it == runs.begin()) return;
  --it;
  ExtentOwnership& run = it->second;
  const uint64_t end = End(run.start, run.len);
  if (point <= run.start || point >= end) return;
  ExtentOwnership tail = run;
  tail.start = point;
  tail.len = end - point;
  run.len = point - run.start;
  runs.emplace(point, tail);
}

void Normalize(Runs& runs) {
  for (auto it = runs.begin(); it != runs.end();) {
    auto next = std::next(it);
    if (next != runs.end() && End(it->second.start, it->second.len) == next->first &&
        it->second.owner == next->second.owner &&
        it->second.refcnt == next->second.refcnt) {
      it->second.len += next->second.len;
      runs.erase(next);
    } else {
      it = next;
    }
  }
}

const ExtentOwnership* Covering(const Runs& runs, uint64_t point) {
  auto it = runs.upper_bound(point);
  if (it == runs.begin()) return nullptr;
  --it;
  return point < End(it->second.start, it->second.len) ? &it->second : nullptr;
}

std::vector<ExtentOwnership> ToVector(const Runs& runs) {
  std::vector<ExtentOwnership> out;
  out.reserve(runs.size());
  for (const auto& [start, run] : runs) {
    (void)start;
    out.push_back(run);
  }
  return out;
}

}  // namespace

ExtentRefDeltaRecord DecodeExtentRefValue(uint64_t start,
                                           std::span<const uint8_t> value) {
  if (value.size() != 20)
    throw std::runtime_error("extentref value 크기가 20바이트가 아님");
  uint64_t len_and_kind = 0, owner = 0;
  int32_t refcnt = 0;
  std::memcpy(&len_and_kind, value.data(), 8);
  std::memcpy(&owner, value.data() + 8, 8);
  std::memcpy(&refcnt, value.data() + 16, 4);
  const uint64_t len = len_and_kind & kPhysExtLenMask;
  const uint64_t kind = len_and_kind >> kPhysExtKindShift;
  End(start, len);
  if (kind != kObjKindNew && kind != kObjKindUpdate)
    throw std::runtime_error("extentref kind가 NEW/UPDATE가 아님");
  if (!owner || !refcnt || (kind == kObjKindNew && refcnt < 0))
    throw std::runtime_error("extentref owner/refcount가 잘못됨");
  return {start, len, owner, refcnt, kind};
}

std::vector<uint8_t> EncodeExtentRefValue(uint64_t len, uint64_t owner,
                                          int32_t refcnt, uint64_t kind) {
  End(0, len);
  if (len > kPhysExtLenMask || !owner || !refcnt ||
      (kind != kObjKindNew && kind != kObjKindUpdate) ||
      (kind == kObjKindNew && refcnt < 0))
    throw std::runtime_error("extentref serialize 값이 잘못됨");
  std::vector<uint8_t> value(20);
  const uint64_t len_and_kind = (kind << kPhysExtKindShift) | len;
  std::memcpy(value.data(), &len_and_kind, 8);
  std::memcpy(value.data() + 8, &owner, 8);
  std::memcpy(value.data() + 16, &refcnt, 4);
  return value;
}

std::vector<ExtentOwnership> ApplyExtentRefDeltaTree(
    const std::vector<ExtentOwnership>& base,
    const std::vector<ExtentRefDeltaRecord>& delta) {
  Runs runs = LoadRuns(base);
  uint64_t previous_end = 0;
  bool first = true;
  for (const auto& record : delta) {
    const uint64_t end = End(record.start, record.len);
    if (record.len > kPhysExtLenMask)
      throw std::runtime_error("extentref delta record 길이가 너무 큼");
    if (!first && record.start < previous_end)
      throw std::runtime_error("extentref delta record 범위가 겹침");
    first = false;
    previous_end = end;
    if (!record.owner || !record.refcnt)
      throw std::runtime_error("extentref delta owner/refcount가 잘못됨");

    Split(runs, record.start);
    Split(runs, end);
    if (record.kind == kObjKindNew) {
      const auto next = runs.lower_bound(record.start);
      if (record.refcnt < 0 || Covering(runs, record.start) ||
          (next != runs.end() && next->first < end))
        throw std::runtime_error("NEW extentref가 기존 ownership과 겹침");
      runs.emplace(record.start, ExtentOwnership{record.start, record.len,
                                                 record.owner, record.refcnt});
      continue;
    }
    if (record.kind != kObjKindUpdate)
      throw std::runtime_error("extentref delta kind가 NEW/UPDATE가 아님");

    uint64_t cursor = record.start;
    auto it = runs.lower_bound(record.start);
    while (cursor < end) {
      if (it == runs.end() || it->first != cursor ||
          (record.owner != UINT64_MAX && it->second.owner != record.owner))
        throw std::runtime_error("UPDATE extentref의 이전 owner/range가 일치하지 않음");
      const int64_t next = it->second.refcnt + record.refcnt;
      if (next < 0 || next > INT32_MAX)
        throw std::runtime_error("UPDATE extentref 누적 refcount가 범위를 벗어남");
      cursor = End(it->second.start, it->second.len);
      if (next == 0)
        it = runs.erase(it);
      else {
        it->second.refcnt = next;
        ++it;
      }
    }
  }
  Normalize(runs);
  return ToVector(runs);
}

std::vector<ExtentRefDeltaRecord> PlanExtentRefDelta(
    const std::vector<ExtentOwnership>& current,
    const std::vector<ExtentOwnership>& target) {
  const Runs before = LoadRuns(current);
  const Runs after = LoadRuns(target);
  std::vector<uint64_t> bounds;
  for (const Runs* runs : {&before, &after})
    for (const auto& [start, run] : *runs) {
      bounds.push_back(start);
      bounds.push_back(End(start, run.len));
    }
  std::sort(bounds.begin(), bounds.end());
  bounds.erase(std::unique(bounds.begin(), bounds.end()), bounds.end());

  std::vector<ExtentRefDeltaRecord> out;
  for (size_t i = 0; i + 1 < bounds.size(); ++i) {
    const uint64_t start = bounds[i], len = bounds[i + 1] - start;
    const ExtentOwnership* old = Covering(before, start);
    const ExtentOwnership* now = Covering(after, start);
    if (!old && !now) continue;
    ExtentRefDeltaRecord record{start, len, 0, 0, 0};
    if (!old) {
      record.owner = now->owner;
      record.refcnt = static_cast<int32_t>(now->refcnt);
      record.kind = kObjKindNew;
    } else {
      if (now && old->owner != now->owner)
        throw std::runtime_error("extentref owner가 mutation 사이에 바뀜");
      const int64_t change = (now ? now->refcnt : 0) - old->refcnt;
      if (!change) continue;
      if (change < INT32_MIN || change > INT32_MAX)
        throw std::runtime_error("extentref refcount delta가 int32 범위를 벗어남");
      record.owner = old->owner;
      record.refcnt = static_cast<int32_t>(change);
      record.kind = kObjKindUpdate;
    }
    if (!out.empty() && out.back().start + out.back().len == record.start &&
        out.back().owner == record.owner && out.back().refcnt == record.refcnt &&
        out.back().kind == record.kind)
      out.back().len += record.len;
    else
      out.push_back(record);
  }
  return out;
}

std::vector<ExtentOwnership> ApplyExtentRefMutation(
    const std::vector<ExtentOwnership>& current,
    const std::vector<ExtentRefMutationDelta>& deltas,
    const std::vector<ExtentOwnership>& additions) {
  Runs runs = LoadRuns(current);
  const Runs original = runs;
  std::vector<std::pair<uint64_t, uint64_t>> ranges;
  ranges.reserve(deltas.size());
  for (const auto& delta : deltas) {
    const uint64_t end = End(delta.start, delta.len);
    if (!delta.refcnt_delta)
      throw std::runtime_error("extentref mutation delta가 0임");
    ranges.emplace_back(delta.start, end);
    Split(runs, delta.start);
    Split(runs, end);
  }
  auto sorted_ranges = ranges;
  std::sort(sorted_ranges.begin(), sorted_ranges.end());
  for (size_t i = 1; i < sorted_ranges.size(); ++i)
    if (sorted_ranges[i].first < sorted_ranges[i - 1].second)
      throw std::runtime_error("extentref mutation delta 범위가 겹침");

  std::map<uint64_t, int64_t> changes;
  for (size_t i = 0; i < deltas.size(); ++i) {
    uint64_t cursor = ranges[i].first;
    auto it = runs.lower_bound(cursor);
    while (cursor < ranges[i].second) {
      if (it == runs.end() || it->first != cursor)
        throw std::runtime_error("extentref mutation 범위를 ownership이 덮지 않음");
      int64_t& change = changes[it->first];
      if ((deltas[i].refcnt_delta > 0 &&
           change > INT64_MAX - deltas[i].refcnt_delta) ||
          (deltas[i].refcnt_delta < 0 &&
           change < INT64_MIN - deltas[i].refcnt_delta))
        throw std::runtime_error("extentref mutation delta 합이 범위를 벗어남");
      change += deltas[i].refcnt_delta;
      cursor = End(it->second.start, it->second.len);
      ++it;
    }
  }

  for (auto it = runs.begin(); it != runs.end();) {
    const auto change = changes.find(it->first);
    if (change == changes.end()) {
      ++it;
      continue;
    }
    if (change->second < -it->second.refcnt ||
        change->second > INT32_MAX - it->second.refcnt)
      throw std::runtime_error("extentref mutation refcount가 범위를 벗어남");
    const int64_t next = it->second.refcnt + change->second;
    if (next == 0)
      it = runs.erase(it);
    else {
      it->second.refcnt = next;
      ++it;
    }
  }

  const Runs added = LoadRuns(additions);
  for (const auto& [start, addition] : added) {
    const uint64_t end = End(start, addition.len);
    const auto old_next = original.lower_bound(start);
    if (Covering(original, start) ||
        (old_next != original.end() && old_next->first < end))
      throw std::runtime_error("새 extentref allocation이 이전 ownership과 겹침");
    const auto next = runs.lower_bound(start);
    if (Covering(runs, start) || (next != runs.end() && next->first < end))
      throw std::runtime_error("새 extentref allocation이 기존 ownership과 겹침");
    runs.emplace(start, addition);
  }
  Normalize(runs);
  return ToVector(runs);
}

}  // namespace apfs
