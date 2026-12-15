"use strict";

const sdk = require("@betterleaks/sdk");
exports.createScanner = sdk.createScanner;
exports.scanSpans = sdk.scanSpans;
exports.scanText = sdk.scanText;
exports.scanFile = sdk.scanFile;
exports.redactLines = sdk.redactLines;
exports.redactText = sdk.redactText;
exports.createRedactor = sdk.createRedactor;
exports.scanGit = sdk.scanGit;
exports.scanGitDiff = sdk.scanGitDiff;
exports.scanDirectory = sdk.scanDirectory;
exports.scanContainer = sdk.scanContainer;
