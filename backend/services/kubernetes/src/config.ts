/**
 * Cluster credential encryption keyring — see ADR-0016.
 * Delegates to `@aicc/shared/crypto`'s fail-closed `loadCredentialKeyring`.
 */
import type { Logger } from '@aicc/shared';
import {
  loadCredentialKeyring as loadSharedCredentialKeyring,
  type Keyring,
} from '@aicc/shared/crypto';

export function loadCredentialKeyring(environment: string, logger: Logger): Keyring | undefined {
  return loadSharedCredentialKeyring(environment, logger);
}
