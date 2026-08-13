// SPDX-License-Identifier: MIT
// Renders a PipelineResult for a given command into text, JSON, or
// Markdown. Formatters never compute severity or recommendations
// themselves -- they only display what the analysis engine already
// decided, keeping "observed fact" vs "judgment" cleanly separated.
#pragma once

#include <ostream>

#include "lpa/Pipeline.hpp"
#include "lpa/Report.hpp"

namespace lpa {

struct OutputOptions {
  bool color = false;
  bool verbose = false;
  bool quiet = false;
};

void renderText(std::ostream &out, CommandKind cmd,
                 const PipelineResult &result, const PipelineOptions &opts,
                 const OutputOptions &outOpts);

void renderJson(std::ostream &out, CommandKind cmd,
                 const PipelineResult &result, const PipelineOptions &opts,
                 const OutputOptions &outOpts);

void renderMarkdown(std::ostream &out, CommandKind cmd,
                     const PipelineResult &result, const PipelineOptions &opts,
                     const OutputOptions &outOpts);

} // namespace lpa
