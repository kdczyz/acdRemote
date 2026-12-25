/**
 * Backward-compatible re-export for macOS MicroVM mirror utilities.
 * Shared dual-channel implementation now lives in `./vm-mirrors.js`.
 */
export {
  DEFAULT_ARTIFACTS,
  DEFAULT_VM_RELEASE_TAG,
  DEFAULT_VM_REPO,
  DEFAULT_WSL_ARTIFACTS,
  DEFAULT_WSL_RELEASE_TAG,
  artifactUrl,
  buildMirrorChannels,
  detectPreferredRegion,
  downloadArtifactWithMirrors,
  fetchVmManifest,
  probeMirrors,
  rankMirrorChannels,
  sha256File,
  summarizeMirrorProbe,
} from './vm-mirrors.js'
