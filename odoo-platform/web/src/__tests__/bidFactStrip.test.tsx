import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { PREVIEW_RFP_WORKSPACE } from '../lib/previewData';
import type { BidFactItem } from '../lib/types';
import { BidFactComplianceStrip } from '../pages/RfpWorkspacePage';

describe('Propose-Only BidFact Compliance Strip states', () => {
  it('renders VERIFIED, PROBABLE, and POSSIBLE bands with evidence_kinds pills and verbatim quotes', () => {
    const onDecide = vi.fn();
    render(<BidFactComplianceStrip facts={PREVIEW_RFP_WORKSPACE.bidFacts} onDecide={onDecide} />);

    // All three ADR-0004 bands rendered
    expect(screen.getByText(/VERIFIED \(99%\)/i)).toBeInTheDocument();
    expect(screen.getByText(/PROBABLE \(80%\)/i)).toBeInTheDocument();
    expect(screen.getByText(/POSSIBLE \(45%\)/i)).toBeInTheDocument();

    // Evidence kinds pills rendered explicitly
    expect(screen.getAllByText('rfp.stated-in-document').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('compliance.certificate-on-file')).toBeInTheDocument();
    expect(screen.getByText('contradiction')).toBeInTheDocument();

    // Verbatim source quote citations rendered
    expect(screen.getByText(/CCTP_Airbus_ZeroTrust_v2\.pdf/i)).toBeInTheDocument();
    expect(screen.getAllByText(/Verbatim Verified/i).length).toBeGreaterThanOrEqual(3);
  });

  it('invokes human Accept and Dismiss callbacks and locks terminal DISMISSED controls', () => {
    const onDecide = vi.fn();
    const facts: BidFactItem[] = [
      { ...PREVIEW_RFP_WORKSPACE.bidFacts[0], id: 'bf-proposed', status: 'PROPOSED' },
      { ...PREVIEW_RFP_WORKSPACE.bidFacts[1], id: 'bf-applied', status: 'APPLIED' },
      { ...PREVIEW_RFP_WORKSPACE.bidFacts[2], id: 'bf-dismissed', status: 'DISMISSED' },
    ];

    render(<BidFactComplianceStrip facts={facts} onDecide={onDecide} />);

    // Proposed fact allows Accept and Dismiss
    const proposedCard = screen.getByTestId('bidfact-card-bf-proposed');
    const acceptBtn = proposedCard.querySelector('button:first-of-type') as HTMLButtonElement;
    const dismissBtn = proposedCard.querySelector('button:last-of-type') as HTMLButtonElement;
    expect(acceptBtn).not.toBeDisabled();
    expect(dismissBtn).not.toBeDisabled();

    fireEvent.click(acceptBtn);
    expect(onDecide).toHaveBeenCalledWith('bf-proposed', 'accept');

    fireEvent.click(dismissBtn);
    expect(onDecide).toHaveBeenCalledWith('bf-proposed', 'dismiss');

    // Applied fact disables Accept (already applied) while still allowing supersede/dismiss
    const appliedCard = screen.getByTestId('bidfact-card-bf-applied');
    const appliedAccept = appliedCard.querySelector('button:first-of-type') as HTMLButtonElement;
    expect(appliedAccept).toBeDisabled();

    // Terminal DISMISSED fact locks BOTH Accept and Dismiss permanently
    const dismissedCard = screen.getByTestId('bidfact-card-bf-dismissed');
    const dismissedButtons = dismissedCard.querySelectorAll('button');
    expect(dismissedButtons[0]).toBeDisabled();
    expect(dismissedButtons[1]).toBeDisabled();
    expect(dismissedButtons[1]).toHaveTextContent(/Dismissed \(Terminal\)/i);
  });

  it('renders an explicit empty state when no facts are proposed', () => {
    render(<BidFactComplianceStrip facts={[]} onDecide={vi.fn()} />);
    expect(screen.getByText(/No BidFacts proposed/i)).toBeInTheDocument();
  });
});
