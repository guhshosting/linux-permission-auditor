// SPDX-License-Identifier: MIT
// The risk/severity engine. Consumes one FileRecord at a time (streaming,
// so memory stays bounded) and produces zero or more Findings. Rules are
// deliberately conservative: see docs/ARCHITECTURE.md for the full
// rationale behind each one.
#pragma once

#include <vector>

#include "lpa/Finding.hpp"

namespace lpa {

class Analyzer {
public:
  std::vector<Finding> analyze(const FileRecord &rec) const;

private:
  void checkWorldWritable(const FileRecord &rec, std::vector<Finding> &out) const;
  void checkSuidSgid(const FileRecord &rec, std::vector<Finding> &out) const;
  void checkOwnership(const FileRecord &rec, std::vector<Finding> &out) const;
  void checkSensitiveFile(const FileRecord &rec, std::vector<Finding> &out) const;
  void checkAcl(const FileRecord &rec, std::vector<Finding> &out) const;
  void checkSymlink(const FileRecord &rec, std::vector<Finding> &out) const;
};

} // namespace lpa
