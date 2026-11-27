import { database } from "../config/database";
import type { Site } from "./site-types";

export interface VerificationChallengeRecord {
  id: string;
  site_id: string;
  token_hash: string;
  hostname: string;
  created_at: string;
  expires_at: string;
  attempts: number;
}

export function getChallengeForSite(
  siteId: string
): VerificationChallengeRecord | undefined {
  return database
    .prepare("SELECT * FROM site_verification_challenges WHERE site_id = ?")
    .get(siteId) as VerificationChallengeRecord | undefined;
}

export function replaceChallenge(
  challenge: VerificationChallengeRecord
): void {
  database.transaction(() => {
    database
      .prepare(
        `UPDATE sites
         SET verification_status = 'pending',
             status = CASE
               WHEN status IN ('active', 'configuration_error')
                 THEN 'pending_verification'
               ELSE status
             END,
             verified_at = NULL,
             verification_method = NULL,
             verified_hostname = NULL,
             updated_at = ?
         WHERE id = ?`
      )
      .run(challenge.created_at, challenge.site_id);
    database
      .prepare("DELETE FROM site_verification_challenges WHERE site_id = ?")
      .run(challenge.site_id);
    database
      .prepare(
        `INSERT INTO site_verification_challenges (
          id, site_id, token_hash, hostname, created_at, expires_at, attempts
        ) VALUES (?, ?, ?, ?, ?, ?, 0)`
      )
      .run(
        challenge.id,
        challenge.site_id,
        challenge.token_hash,
        challenge.hostname,
        challenge.created_at,
        challenge.expires_at
      );
  })();
}

export function incrementChallengeAttempts(
  siteId: string,
  challengeId: string,
  maximumAttempts: number,
  now: string
): VerificationChallengeRecord | undefined {
  const result = database.transaction(() => {
    const updated = database
      .prepare(
        `UPDATE site_verification_challenges
         SET attempts = attempts + 1
         WHERE site_id = ? AND id = ? AND attempts < ? AND expires_at > ?`
      )
      .run(siteId, challengeId, maximumAttempts, now);

    if (updated.changes > 0) {
      database
        .prepare(
          "UPDATE sites SET verification_status = 'pending', updated_at = ? WHERE id = ?"
        )
        .run(now, siteId);
    }

    return updated;
  })();

  return result.changes > 0 ? getChallengeForSite(siteId) : undefined;
}

export function markVerificationError(
  siteId: string,
  challengeId: string,
  now: string
): void {
  database
    .prepare(
      `UPDATE sites
       SET verification_status = 'error', updated_at = ?
       WHERE id = ? AND EXISTS (
         SELECT 1 FROM site_verification_challenges
         WHERE site_id = ? AND id = ?
       )`
    )
    .run(now, siteId, siteId, challengeId);
}

export function markSiteVerified(
  siteId: string,
  challengeId: string,
  hostname: string,
  maximumAttempts: number,
  now: string
): Site | undefined {
  return database.transaction(() => {
    const challenge = getChallengeForSite(siteId);
    const site = database
      .prepare("SELECT * FROM sites WHERE id = ?")
      .get(siteId) as Site | undefined;

    if (
      !challenge ||
      challenge.id !== challengeId ||
      challenge.hostname !== hostname ||
      challenge.expires_at <= now ||
      challenge.attempts > maximumAttempts ||
      !site ||
      hostname !== `_qro-sentinel-verification.${site.domain}`
    ) {
      return undefined;
    }

    database
      .prepare(
        `UPDATE sites
         SET status = CASE
               WHEN status IN ('pending_verification', 'configuration_error')
                 THEN 'active'
               ELSE status
             END,
             verification_status = 'verified',
             verified_at = ?,
             verification_method = 'dns_txt',
             verified_hostname = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(now, site.domain, now, siteId);
    database
      .prepare("DELETE FROM site_verification_challenges WHERE id = ?")
      .run(challengeId);

    return database
      .prepare("SELECT * FROM sites WHERE id = ?")
      .get(siteId) as Site | undefined;
  })();
}
