# Betterleaks

Find leaked credentials in text, files, and Git history. The `betterleaks` npm package includes the Betterleaks CLI and an in-process scanner for Node.js.

## Install

```sh
npm install betterleaks
```

We've paused npm publishing for macOS pending [our appeal](https://github.com/github/advisory-database/issues/12684#issue-7015597319).
On macOS, [build the Node.js examples locally](https://github.com/betterleaks/betterleaks/tree/main/examples#nodejs-on-macos)
or install the CLI with `brew install --cask betterleaks/tap/betterleaks`.

npm installs the prebuilt binary for your platform through an exact-version optional dependency. Keep optional dependencies enabled. Installation works with `--ignore-scripts` and requires no compiler or Go installation.

For a Node application that only needs the scanning API, install `@betterleaks/sdk` and import it from `"@betterleaks/sdk"`. See the [SDK quickstart](https://www.npmjs.com/package/@betterleaks/sdk).

## Scan from Node.js

```js
import { scanFile, scanText } from "betterleaks";

const text = await scanText("hello world");
console.log(text.summary.findings); // 0

const report = await scanFile("settings.env");
for (const finding of report.findings) {
  console.log(finding.rule_id, finding.location.path, finding.location.start_line);
}
```

CommonJS supports `const { scanText, scanFile } = require("betterleaks")`. TypeScript declarations are included.

For custom rules, import `createScanner` from `"betterleaks"` and call `await createScanner({ configPath: "./betterleaks.toml" })` or `await createScanner({ configToml: toml })`. The returned scanner supports `scanText` and `scanFile` and compiles its rules once. Call `scanner.close()` when finished.

The [runnable Node.js examples](https://github.com/betterleaks/betterleaks/tree/main/examples#python-and-nodejs) use `@betterleaks/sdk`. They show how to scan text, files and Git history, and how to redact a stream.

Both functions return a promise and run the scan off the JavaScript thread using the built-in rules. A scan with no matches resolves with an empty `findings` array. File reads, invalid input, and scan limits can reject the promise. The default limits are 8 MiB of input and 10,000 findings per scan. Findings can contain raw credentials in `match.value` and `match.full`. Log rule IDs and locations when reporting detections.

`scanFile(path)` accepts one local regular file and applies filesystem rules. Use `scanDirectory` for a tree, `scanGit` for local history, `scanGitDiff` for added lines, and `scanContainer` for images. To redact a complete message, use `redactText` or `createRedactor`. The [SDK guide](https://www.npmjs.com/package/@betterleaks/sdk) covers options, cancellation, and incremental delivery.

## Run the CLI

```sh
npx betterleaks --version
npx betterleaks git .
```

| Platform (x64 and arm64) | CLI | Node.js API |
| --- | --- | --- |
| macOS | Paused on npm | Paused on npm |
| Linux | Yes | glibc 2.35+ |
| Windows | Yes | — |

See the [Betterleaks project](https://github.com/betterleaks/betterleaks) for rule configuration, scan sources, and CLI usage.
