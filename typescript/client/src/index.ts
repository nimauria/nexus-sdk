export {
  NexusClient,
  type ActivationResult,
  type DownloadProgress,
  type DownloadResult,
  type NexusClientOptions,
  type UpdateCheckResult,
  type VerifiedRelease,
} from './client.ts';
export {
  NexusError,
  NexusProtocolError,
  NexusRequestError,
  NexusUnavailableError,
  NexusVerificationError,
  type VerificationCode,
} from './errors.ts';
export { HttpTransport, type FetchLike } from './http.ts';
export { HttpMetadataSource } from './metadata-source.ts';
export {
  FileTrustStore,
  MemoryStateStore,
  writeFileAtomic,
  type NexusStateStore,
} from './store.ts';
export {
  LEASE_TYPE,
  LICENSING_KEYS_TARGET,
  deviceKeyIds,
  evaluateLease,
  parseLicensingKeys,
  type LeaseDocument,
  type LeaseExpectation,
  type LeaseState,
  type LeaseVerification,
} from './lease.ts';
export {
  UpdateInstaller,
  type InstallContext,
  type InstallerHooks,
  type InstallRequest,
  type InstallResult,
  type InstallStage,
  type UpdateInstallerOptions,
} from './installer.ts';
export {
  UnsafeArchiveError,
  defaultExtractLimits,
  extractTarGz,
  type ExtractLimits,
  type ExtractResult,
} from './tar.ts';
export { compareVersions, isValidVersion } from './versions.ts';
export {
  API_KEYS_TARGET,
  ENDPOINTS_TARGET,
  REVOCATIONS_TARGET,
  InstallationKey,
  treeDigest,
  type EndpointsDocument,
  type RevocationsDocument,
} from './lockdown.ts';
export { sanitizeErrorCode, sanitizeErrorMessage } from './sanitize.ts';
export { sha256File } from './files.ts';
export {
  evaluateInstallation,
  installedTree,
  revocationLookups,
  type EvaluationContext,
  type EvaluationInput,
  type RevokedHash,
  type FileVerification,
  type FileVerificationStatus,
  type InstallationVerification,
  type InstallationVerificationStatus,
  type InstalledTree,
  type TreeVerification,
  type VerifyInstallationOptions,
} from './verify.ts';
export {
  activationChallenge,
  type ArtifactOffer,
  type InstallationCredentials,
  type IntegrityComponent,
  type InstallationRegisterRequest,
  type InstallationStatusRequest,
  type Platform,
  type ReleaseOffer,
  type UpdateCheckRequest,
  type UpdateCheckResponse,
  type UpdatePolicy,
  type UpdateReport,
  type UpdateReportStatus,
} from './protocol.ts';
