export type { ChallengeConfig } from "./challenge/endpoints";
export {
  challengeEndpoints,
  challengeSubject,
  POW_TOKEN_HEADER,
} from "./challenge/endpoints";
export type {
  Challenge,
  IssueOptions,
  Solution,
  VerifyFailure,
  VerifyOptions,
  VerifyResult,
} from "./challenge/pow";
export {
  consumeSalt,
  issueChallenge,
  reserveSalt,
  solveChallenge,
  verifySolution,
} from "./challenge/pow";
export type {
  IssueTokenOptions,
  TokenFailure,
  TokenResult,
  VerifyTokenOptions,
} from "./challenge/token";
export { issueToken, verifyToken } from "./challenge/token";
export type { BotOptions } from "./detectors/bot";
export { botDetector } from "./detectors/bot";
export type { CompromisedPasswordOptions } from "./detectors/compromised-password";
export { compromisedPasswordDetector } from "./detectors/compromised-password";
export type { CredentialStuffingOptions } from "./detectors/credential-stuffing";
export { credentialStuffingDetector } from "./detectors/credential-stuffing";
export type {
  DefaultDetectorsOptions,
  DefaultVelocityOptions,
} from "./detectors/defaults";
export { DEFAULT_VELOCITY_PATHS, defaultDetectors } from "./detectors/defaults";
export { DEFAULT_DISPOSABLE_DOMAINS } from "./detectors/disposable-domains";
export type { DisposableEmailOptions } from "./detectors/disposable-email";
export { disposableEmailDetector } from "./detectors/disposable-email";
export type {
  GeoBlockOptions,
  GeoLocation,
  GeoLookup,
  ImpossibleTravelOptions,
} from "./detectors/geo";
export {
  geoBlockDetector,
  haversineKm,
  impossibleTravelDetector,
} from "./detectors/geo";
export type {
  MmdbCityResult,
  MmdbGeoLookupOptions,
  MmdbReaderLike,
} from "./detectors/geo-adapters";
export { mmdbGeoLookup } from "./detectors/geo-adapters";
export type {
  IpReputation,
  IpReputationLookup,
  StaleAccountOptions,
  SuspiciousIpOptions,
} from "./detectors/reputation";
export {
  staleAccountDetector,
  suspiciousIpDetector,
} from "./detectors/reputation";
export type { VelocityOptions, VelocityRule } from "./detectors/velocity";
export {
  velocityDetector,
  velocityRateLimitRules,
} from "./detectors/velocity";
export {
  SENTINEL_ERROR_CODES,
  type SentinelErrorCode,
} from "./error-codes";
export { sentinel } from "./plugin";
export {
  aggregate,
  downgradeForLogMode,
  messageForCode,
  observeDetectors,
  runDetectors,
  selectDetectors,
} from "./runner";
export {
  hashSubject,
  isAtomicConsume,
  KEY_PREFIX,
  key,
  powSaltKey,
} from "./store/keys";
export type { MemoryStoreOptions } from "./store/memory";
export { memoryStore } from "./store/memory";
export type { RedisClientLike, RedisStoreOptions } from "./store/redis";
export { redisStore } from "./store/redis";
export type { RiskFlag, RiskSubjectKind } from "./store/risk";
export { flagRisk, readRiskFlag } from "./store/risk";
export type {
  SecondaryStorageLike,
  SecondaryStorageSource,
  SecondaryStorageStoreOptions,
} from "./store/secondary-storage";
export { secondaryStorageStore } from "./store/secondary-storage";
export type {
  Decision,
  Detector,
  DetectorContext,
  DetectorResult,
  SecurityAction,
  SecurityEvent,
  SecurityEventEmitter,
  SecurityEventName,
  SentinelLogger,
  SentinelOptions,
  SentinelStore,
  VisitorFingerprintOptions,
} from "./types";
export { ipInAnyCidr, ipInCidr } from "./util/cidr";
export type { ParsedEmail } from "./util/email";
export { emailDomain, normalizeEmail, parseEmail } from "./util/email";
export type {
  VisitorVerifyFailure,
  VisitorVerifyResult,
} from "./visitor";
export {
  generateVisitorId,
  resolveOrIssueVisitorId,
  signVisitorId,
  VISITOR_ID_COOKIE,
  VISITOR_ID_HEADER,
  verifyVisitorId,
} from "./visitor";
