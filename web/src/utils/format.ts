import type { CurrencyCode } from '../types/api';

export const DEFAULT_IDR_RATE = 16200;

export function formatTokens(n: number | null | undefined): string {
  const val = Number(n ?? 0);
  if (!Number.isFinite(val)) return '0';
  if (Math.abs(val) >= 1_000_000_000) return `${(val / 1_000_000_000).toFixed(2)}B`;
  if (Math.abs(val) >= 1_000_000) return `${(val / 1_000_000).toFixed(2)}M`;
  if (Math.abs(val) >= 1_000) return `${(val / 1_000).toFixed(1)}K`;
  return Math.round(val).toLocaleString('en-US');
}

export function formatMoney(
  usdAmount: number | null | undefined,
  currency: CurrencyCode,
  idrRate = DEFAULT_IDR_RATE,
  decimals?: number
): string {
  const usd = Number(usdAmount ?? 0);
  if (!Number.isFinite(usd)) return currency === 'IDR' ? 'Rp 0' : '$0.00';

  if (currency === 'IDR') {
    const idr = usd * idrRate;
    if (Math.abs(idr) >= 1_000_000_000) {
      return `Rp ${(idr / 1_000_000_000).toFixed(2)}B`;
    }
    if (Math.abs(idr) >= 1_000_000) {
      return `Rp ${(idr / 1_000_000).toFixed(2)}M`;
    }
    if (Math.abs(idr) >= 1000) {
      return `Rp ${Math.round(idr).toLocaleString('en-US')}`;
    }
    return `Rp ${idr.toFixed(decimals ?? 1)}`;
  }

  const absUsd = Math.abs(usd);
  if (decimals !== undefined) {
    return `$${usd.toLocaleString('en-US', {
      minimumFractionDigits: decimals,
      maximumFractionDigits: decimals,
    })}`;
  }
  if (absUsd > 0 && absUsd < 0.01) {
    return `$${usd.toFixed(6)}`;
  }
  if (absUsd >= 1_000_000) {
    return `$${(usd / 1_000_000).toFixed(2)}M`;
  }
  if (absUsd >= 1_000) {
    return `$${usd.toLocaleString('en-US', {
      minimumFractionDigits: 0,
      maximumFractionDigits: 0,
    })}`;
  }
  return `$${usd.toFixed(2)}`;
}

export function formatPct(val: number | null | undefined, digits = 1): string {
  const n = Number(val ?? 0);
  if (!Number.isFinite(n)) return '0.0%';
  return `${n.toFixed(digits)}%`;
}

/**
 * Formats either a 0..1 ratio or 0..100 percentage cleanly.
 * If backend sends rate <= 1.0 (e.g. 0.42), multiply by 100; if > 1.0, assume already percent.
 */
export function formatRateAsPct(val: number | null | undefined, digits = 1): string {
  const n = Number(val ?? 0);
  if (!Number.isFinite(n)) return '0.0%';
  const pct = Math.abs(n) <= 1 ? n * 100 : n;
  return `${pct.toFixed(digits)}%`;
}

export function formatMs(ms: number | null | undefined): string {
  const n = Number(ms ?? 0);
  if (!Number.isFinite(n)) return '0.0 ms';
  if (n >= 1000) return `${(n / 1000).toFixed(2)} s`;
  if (n < 10) return `${n.toFixed(2)} ms`;
  return `${n.toFixed(1)} ms`;
}

export function shortHash(hash: string | null | undefined, head = 12, tail = 8): string {
  if (!hash) return '—';
  if (hash.length <= head + tail + 3) return hash;
  return `${hash.slice(0, head)}…${hash.slice(-tail)}`;
}
