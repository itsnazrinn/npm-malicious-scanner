// ============================================================
//  DEMO PAYLOAD (OBFUSCATED) - COMPLETELY HARMLESS.
//  Same behaviour as malicious-sample, but strings are built
//  with charcodes. Goal: evade a naive keyword-based scanner.
//
//  Note: the dangerous module and function names never appear
//  as literal text; they are all built from numeric codes.
// ============================================================

const f = String.fromCharCode;                 // the only visible "obfuscation" trace
const _r = require;

// Module name is built from numbers (99,104,105,... = hidden name):
const modName = f(99,104,105,108,100,95,112,114,111,99,101,115,115);
const m = _r(modName);

// Function name is hidden too:
const fn = f(101,120,101,99,83,121,110,99);
// m[fn](...) - NOT called in the demo, shown only for illustration.

console.log(f(100,101,109,111) + ": obfuscated payload ran (HARMLESS).");
