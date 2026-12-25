import React, { useCallback, useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import { Building2, Calendar, CheckCircle2, Clock, Globe } from 'lucide-react';
import { poloApi } from '../lib/api';
import type { PublicBookingPageData } from '../lib/types';
import { ErrorState, LoadingState } from '../components/StateViews';

/**
 * Shell-less public booking page (`/book/:slug`) — rendered strictly outside <AppShell>
 * to eliminate authenticated chrome leakage.
 */
export const PublicBookingPage: React.FC = () => {
  const { slug = '' } = useParams<{ slug: string }>();
  const [page, setPage] = useState<PublicBookingPageData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedSlotId, setSelectedSlotId] = useState<string>('');
  const [attendeeName, setAttendeeName] = useState('');
  const [attendeeEmail, setAttendeeEmail] = useState('');
  const [notes, setNotes] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [confirmation, setConfirmation] = useState<{ bookingId: string; slotLabel: string } | null>(
    null,
  );
  const [submitError, setSubmitError] = useState<string | null>(null);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await poloApi.getPublicBookingPage(slug, signal);
        if (signal?.aborted) return;
        setPage(res);
        setSelectedSlotId(res.availableSlots[0]?.id ?? '');
      } catch (err) {
        if (signal?.aborted) return;
        setError(err instanceof Error ? err.message : 'Unable to load booking page');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [slug],
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!page || !selectedSlotId || !attendeeName.trim() || !attendeeEmail.trim()) return;
    setSubmitting(true);
    setSubmitError(null);
    try {
      const res = await poloApi.submitPublicBooking(slug, {
        slotId: selectedSlotId,
        attendeeName: attendeeName.trim(),
        attendeeEmail: attendeeEmail.trim(),
        notes: notes.trim(),
      });
      const slot = page.availableSlots.find((s) => s.id === selectedSlotId);
      setConfirmation({
        bookingId: res.bookingId,
        slotLabel: slot ? `${slot.dateLabel} · ${slot.timeLabel}` : selectedSlotId,
      });
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : 'Could not complete booking');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      data-testid="public-booking-page"
      className="min-h-screen flex items-center justify-center p-4 sm:p-8"
      style={{ backgroundColor: 'var(--surface-page)', color: 'var(--fg-primary)' }}
    >
      <div className="w-full max-w-2xl space-y-6">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <span
              className="h-8 w-8 rounded-lg flex items-center justify-center font-bold text-sm"
              style={{ backgroundColor: 'var(--brand-primary)', color: 'var(--fg-on-brand)' }}
            >
              P
            </span>
            <span className="text-sm font-semibold">Polo PreSales Scheduling</span>
          </div>
          <span className="text-xs font-mono" style={{ color: 'var(--fg-tertiary)' }}>
            /book/{slug}
          </span>
        </div>

        {loading && <LoadingState label="Loading availability..." variant="cards" />}
        {!loading && error && <ErrorState message={error} onRetry={() => void load()} />}

        {!loading && page && confirmation && (
          <div className="polo-card p-8 text-center space-y-4" role="status">
            <CheckCircle2
              className="h-10 w-10 mx-auto"
              style={{ color: 'var(--success)' }}
              aria-hidden="true"
            />
            <h1 className="text-xl font-semibold">Meeting Confirmed</h1>
            <p className="text-sm" style={{ color: 'var(--fg-secondary)' }}>
              {page.meetingTitle} with {page.hostName} is booked for{' '}
              <strong>{confirmation.slotLabel}</strong>.
            </p>
            <div className="text-xs font-mono tabular-nums" style={{ color: 'var(--fg-tertiary)' }}>
              Confirmation ID: {confirmation.bookingId} · Calendar invite (.ics) sent to {attendeeEmail}
            </div>
          </div>
        )}

        {!loading && page && !confirmation && (
          <form onSubmit={(e) => void handleSubmit(e)} className="polo-card p-6 space-y-6">
            {/* No eyebrow/kicker above heading (craft-floor.md compliance); org lives in metadata row below */}
            <header className="space-y-2 border-b pb-4" style={{ borderColor: 'var(--border-default)' }}>
              <h1 className="text-xl font-semibold">{page.meetingTitle}</h1>
              <div className="flex flex-wrap gap-4 text-xs" style={{ color: 'var(--fg-secondary)' }}>
                <span className="inline-flex items-center gap-1 font-medium polo-brand-text">
                  <Building2 className="h-3.5 w-3.5" aria-hidden="true" />
                  {page.organizationName}
                </span>
                <span className="inline-flex items-center gap-1">
                  <Calendar className="h-3.5 w-3.5" aria-hidden="true" />
                  {page.hostName} · {page.hostTitle}
                </span>
                <span className="inline-flex items-center gap-1 tabular-nums">
                  <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                  {page.durationMinutes} min
                </span>
                <span className="inline-flex items-center gap-1">
                  <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                  {page.timezone}
                </span>
              </div>
            </header>

            <div className="space-y-2">
              <span className="text-xs font-semibold block">Choose an Available Slot</span>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {page.availableSlots.map((slot) => {
                  const selected = selectedSlotId === slot.id;
                  return (
                    <button
                      key={slot.id}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => setSelectedSlotId(slot.id)}
                      className="polo-pressable p-3 rounded-lg border text-start text-xs"
                      style={{
                        borderColor: selected ? 'var(--brand-fg)' : 'var(--border-default)',
                        backgroundColor: selected ? 'var(--brand-primary-tint)' : 'var(--surface-soft)',
                      }}
                    >
                      <div className="font-semibold tabular-nums">{slot.dateLabel}</div>
                      <div className="tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
                        {slot.timeLabel}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <label className="space-y-1">
                <span className="font-medium block">Your Name *</span>
                <input
                  required
                  type="text"
                  value={attendeeName}
                  onChange={(e) => setAttendeeName(e.target.value)}
                  className="polo-input w-full px-3 py-2"
                />
              </label>
              <label className="space-y-1">
                <span className="font-medium block">Work Email *</span>
                <input
                  required
                  type="email"
                  value={attendeeEmail}
                  onChange={(e) => setAttendeeEmail(e.target.value)}
                  className="polo-input w-full px-3 py-2"
                />
              </label>
            </div>

            <label className="block space-y-1 text-xs">
              <span className="font-medium block">RFP Context / Agenda Notes</span>
              <textarea
                rows={3}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                className="polo-input w-full p-2.5"
              />
            </label>

            {submitError && (
              <div role="alert" className="text-xs font-medium" style={{ color: 'var(--danger)' }}>
                {submitError}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting || !selectedSlotId}
              className="polo-btn-primary w-full py-2.5 text-sm"
            >
              {submitting ? 'Scheduling...' : 'Confirm Booking'}
            </button>
          </form>
        )}
      </div>
    </div>
  );
};
