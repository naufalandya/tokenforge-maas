import React from 'react';

export type PillTone = 'emerald' | 'amber' | 'rose' | 'blue' | 'slate';

interface StatusPillProps {
  label: string;
  tone?: PillTone;
  dot?: boolean;
  mono?: boolean;
  className?: string;
}

const TONE_CLASSES: Record<PillTone, string> = {
  emerald: 'text-[#0F766E] bg-[#F0FDFA] border-[#CCFBF1]',
  amber: 'text-[#92400E] bg-[#FFFBEB] border-[#FDE68A]',
  rose: 'text-[#B91C1C] bg-[#FEF2F2] border-[#FECACA]',
  blue: 'text-[#0F4C81] bg-[#F0F7FF] border-[#CFE3F8]',
  slate: 'text-[#44403C] bg-[#F4F3EF] border-[#E4E1DA]',
};

const DOT_CLASSES: Record<PillTone, string> = {
  emerald: 'bg-[#0F766E]',
  amber: 'bg-[#B45309]',
  rose: 'bg-[#B91C1C]',
  blue: 'bg-[#0F4C81]',
  slate: 'bg-[#78716C]',
};

export function inferTone(status: string | null | undefined): PillTone {
  const s = (status ?? '').toUpperCase().trim();
  if (
    [
      'GO',
      'CERTIFIED',
      'VALID',
      'SAFE',
      'MIGRATE',
      'ONLINE',
      'OK',
      'HEALTHY',
      'PASS',
      'PASSED',
      'ACTIVE',
      'HIT',
      'ALLOW',
      'ALLOWED',
      'VERIFIED',
      'APPROVED',
      'CLEAN',
      'LOW',
      'LOW_RISK',
      'REDACTED_SAFE',
      'PII_REDACTED',
    ].includes(s)
  ) {
    return 'emerald';
  }
  if (
    [
      'WARN',
      'WARNING',
      'STAGED',
      'STAGING',
      'SAMPLED',
      'SAMPLED_MODERATION',
      'HOLD',
      'MISS',
      'BYPASS',
      'DEGRADED',
      'PENDING',
      'REQUIRE_APPROVAL',
      'PENDING_APPROVAL',
      'APPROVAL_REQUIRED',
      'MEDIUM',
      'MODERATE',
      'REDACTED',
      'CONSUMED',
      'USED',
      'FLAG',
      'FLAGGED',
      'HALLUCINATION_FLAGGED',
    ].includes(s)
  ) {
    return 'amber';
  }
  if (
    [
      'NO_GO',
      'NO-GO',
      'BLOCKED',
      'BLOCK',
      'BLOCKED_POISON',
      'QUARANTINED',
      'LEAKY',
      'VULNERABLE',
      'INVALID',
      'FAIL',
      'FAILED',
      'OFFLINE',
      'TAMPERED',
      'CRITICAL',
      'HIGH',
      'HIGH_RISK',
      'DENY',
      'DENIED',
      'REJECTED',
      'EXPIRED',
      'MALICIOUS',
      'INJECTION_DETECTED',
    ].includes(s)
  ) {
    return 'rose';
  }
  if (['STRICT_INLINE', 'REGULATED-FSI', 'GOV-SOVEREIGN', 'OLLAMA'].includes(s)) {
    return 'blue';
  }
  return 'slate';
}

export const StatusPill: React.FC<StatusPillProps> = ({
  label,
  tone,
  dot = false,
  mono = true,
  className = '',
}) => {
  const resolvedTone = tone ?? inferTone(label);
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[3px] border px-1.5 py-[2px] text-[11px] font-medium leading-tight tracking-[0.01em] whitespace-nowrap ${
        mono ? 'font-mono' : ''
      } ${TONE_CLASSES[resolvedTone]} ${className}`}
    >
      {dot && (
        <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${DOT_CLASSES[resolvedTone]}`} />
      )}
      {label}
    </span>
  );
};
