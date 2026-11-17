# Improvement Plan Progress (improve-plan.md)

## Phase 1: Critical Fixes
- [x] **Step-1**: Fix raw key leak in Cipher.init
- [x] **Step-2**: Fix pyproject.toml package data
- [x] **Step-3**: Fix config validation, hex padding, NaN sort, and bool-as-int
- [x] **Step-4**: Fix path traversal in serve-dist.mjs
- [ ] **Step-5**: Fix thread-safe session teardown
- [ ] **Step-6**: Fix CSP and GCMParameterSpec handling

## Phase 2: Hook Coverage Expansion
- [ ] **Step-7**: Add Android Keystore provider observation hooks
- [ ] **Step-8**: Add Key Derivation Function (KDF) hooks
- [ ] **Step-9**: Add asymmetric Signature hooks
- [ ] **Step-10**: Add BoringSSL AEAD native hooks
- [ ] **Step-11**: Add ClassLoader enumeration for packed/dynamic apps
- [ ] **Step-12**: Add modern root/emulator indicators
- [ ] **Step-13**: Configurable stack trace collection and in-script batching
- [ ] **Step-14**: Lazy native module hooking via dlopen watch

## Phase 3: Viewer Enhancement
- [ ] **Step-15**: Viewer — O(1) event lookup and stack trace search
- [ ] **Step-16**: Viewer — Copy as Base64 and format options
- [ ] **Step-17**: Viewer — Fix accessibility issues
- [ ] **Step-18**: Viewer — Fix CSP, DropZone validation, and selected event desync

## Phase 4: Quality & Performance
- [ ] **Step-19**: OWASP MASVS mapping in reports
- [ ] **Step-20**: Deduplicate CLI commands and single version source
- [ ] **Step-21**: Replace silent exception swallowing with logging
- [ ] **Step-22**: Add functional E2E Playwright tests
- [ ] **Step-23**: Buffered disk writes in logger

## Phase 5: CV Polish & Finalization
- [ ] **Step-24**: Demo recording and README update
- [ ] **Step-25**: Update improve-plan.md, EVENT_SCHEMA.md, and STATE.md
