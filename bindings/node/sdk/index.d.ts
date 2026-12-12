/** Zero-based UTF-8 byte offsets, with an exclusive end. */
export interface Span { start: number; end: number }
export function scanSpans(text: string, attributes?: Record<string, string>): Promise<Span[]>;

export interface SourceSummary {
  counts?: Record<string, number>;
}

export interface ScanResult {
  schema_version: 1;
  engine_version: string;
  config_hash: string;
  findings: Finding[];
  summary: { bytes_inspected: number; findings: number; warnings?: number; source_summary?: SourceSummary };
}

export interface Match {
  full: string;
  value: string;
  entropy?: number;
  fingerprint?: string;
  captures?: Record<string, string>;
  context?: string;
}

/** Lines and byte columns are one-based. */
export interface Location {
  path?: string;
  start_line?: number;
  end_line?: number;
  start_column?: number;
  end_column?: number;
}

interface Detection {
  rule_id: string;
  rule_hash?: string;
  match: Match;
  location: Location;
  encodings?: string[];
  decode_depth?: number;
}

export type ValidationStatus = "valid" | "invalid" | "revoked" | "unknown" | "error" | "needs_validation";

/** Validation status and optional identity and capabilities from the configured rule. */
export interface Analysis {
  status: ValidationStatus;
  status_reason?: string;
  status_metadata?: Record<string, unknown>;
  severity?: "unknown" | "medium" | "high";
  identity?: {
    id?: string; name?: string; username?: string; email?: string;
    account?: { id?: string; name?: string; domains?: string[] };
  };
  capabilities?: ("read" | "write" | "read_secrets" | "create_credentials" | "manage_users" | "admin")[];
  metadata?: Record<string, unknown>;
}

export interface Finding extends Detection {
  analysis?: Analysis;
  description: string;
  confidence: string;
  tags?: string[];
  attributes?: Record<string, string>;
  component_sets?: { analysis?: Pick<Analysis, "status" | "severity">; components: (Detection & { optional?: boolean })[] }[];
  component_sets_truncated?: boolean;
}

/** Scan up to 8 MiB of UTF-8 text with the built-in rules. */
export function scanText(text: string, attributes?: Record<string, string>): Promise<ScanResult>;

/** Scan one local regular file with filesystem rules and path metadata. */
export function scanFile(path: string): Promise<ScanResult>;

interface EngineOptions {
  workers?: number;
  maxDecodeDepth?: number;
  maxInputBytes?: number;
  /** Read TOML from this path. With configToml, use it as the inline config's source name. */
  configPath?: string;
  /** Supply TOML directly. It can extend the built-in rules. */
  configToml?: string;
}

export interface ScannerOptions extends EngineOptions {
  maxFindings?: number;
  /** Run configured validation rules. May send credentials to providers. */
  validate?: boolean;
  /** Include identity and permissions for valid findings. Implies validate. */
  analyze?: boolean;
  minimumConfidence?: "low" | "medium" | "high";
  /** Opt in to retaining surrounding text, e.g. "2L" or "60C". */
  matchContext?: string;
  /** Replace default inline allow markers. An empty array disables them. */
  allowSignatures?: string[];
  ignoredFingerprints?: string[];
  /** Nonempty HMAC-SHA-256 key. Ignored fingerprints must use the same mode. */
  fingerprintKey?: Uint8Array;
  /** Mask credential values before returning findings. */
  redact?: boolean;
}

export interface RedactorOptions extends EngineOptions {
  /** Defaults to [REDACTED]. Use {n} to number distinct values per call. */
  replacement?: string;
  minimumConfidence?: "low" | "medium" | "high";
}

export type TextChunks = Iterable<string | Uint8Array> | AsyncIterable<string | Uint8Array>;
/** Redact complete LF/CRLF records. Numbering restarts on every line. */
export function redactLines(input: TextChunks, attributes?: Record<string, string>): AsyncGenerator<string>;

export interface Redactor {
  redactLines: typeof redactLines;
  /** Async generator transform for node:stream/promises pipeline(). */
  createTransform(attributes?: Record<string, string>): (source: TextChunks) => AsyncGenerator<string>;
  redactText(text: string, attributes?: Record<string, string>): Promise<string>;
  close(): void;
}

export function createRedactor(options?: RedactorOptions): Promise<Redactor>;
export function redactText(text: string, attributes?: Record<string, string>): Promise<string>;

export interface SourceOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Fail on source warnings. Defaults to true. */
  strict?: boolean;
  /** Stream provisional findings. Return false to stop. The final findings array is empty. */
  onFinding?: (finding: Finding) => void | boolean | Promise<void | boolean>;
}

export interface GitOptions extends SourceOptions {
  revision?: string;
  commits?: string[];
  maxCommits?: number;
  include?: string[];
  exclude?: string[];
}

export function scanGit(path: string, options?: GitOptions): Promise<ScanResult>;
export function scanGitDiff(diff: string, options?: SourceOptions): Promise<ScanResult>;
export function scanDirectory(path: string, options?: SourceOptions): Promise<ScanResult>;

type ContainerTarget =
  | { archive: string; ociLayout?: never; registry?: never; docker?: never; podman?: never }
  | { ociLayout: string; archive?: never; registry?: never; docker?: never; podman?: never }
  | { registry: string; useLocalCredentials?: boolean; archive?: never; ociLayout?: never; docker?: never; podman?: never }
  | { docker: string; daemonHost?: string; archive?: never; ociLayout?: never; registry?: never; podman?: never }
  | { podman: string; daemonHost?: string; archive?: never; ociLayout?: never; registry?: never; docker?: never };

export type ContainerOptions = SourceOptions & ContainerTarget & {
  platforms?: string[];
  /** Per layer file. Defaults to the scanner input limit. */
  maxFileBytes?: number;
  /** Expanded outer tar size. Defaults to 20 GiB. */
  maxArchiveBytes?: number;
  /** Nested archive expansion, from 0 through 8. */
  maxArchiveDepth?: number;
};

export function scanContainer(options: ContainerOptions): Promise<ScanResult>;

export interface Scanner {
  scanSpans: typeof scanSpans;
  scanContainer: typeof scanContainer;
  scanGit: typeof scanGit;
  scanGitDiff: typeof scanGitDiff;
  scanDirectory: typeof scanDirectory;
  scanText(text: string, attributes?: Record<string, string>): Promise<ScanResult>;
  scanFile(path: string): Promise<ScanResult>;
  /** Stop accepting scans. Already submitted scans finish normally. Safe to call repeatedly. */
  close(): void;
}

/** Load and compile rules once for this scanner. Omit options to use the built-in rules. */
export function createScanner(options?: ScannerOptions): Promise<Scanner>;
