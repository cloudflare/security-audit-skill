"use strict";

/**
 * The severity and confidence levels of a finding, in rising order. A leaf module with no requires:
 * attack-classes.cjs fills {{SEVERITIES}} and {{CONFIDENCES}} from these lists, and diff-review/gate.cjs
 * checks every reply against them and re-exports them, so neither file requires the other.
 */
const SEVERITIES = ["low", "medium", "high", "critical"];
const CONFIDENCES = ["low", "medium", "high"];

module.exports = { CONFIDENCES, SEVERITIES };
