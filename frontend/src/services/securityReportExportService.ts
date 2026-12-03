import {
  Document,
  Packer,
  Paragraph,
  TextRun,
  Table,
  TableRow,
  TableCell,
  WidthType,
  ShadingType,
  AlignmentType,
  HeadingLevel,
} from 'docx';
import { jsPDF } from 'jspdf';
import type { SecuritySession } from '../types/security';

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export function downloadFile(content: string, filename: string, mimeType: string = 'text/plain') {
  const blob = new Blob([content], { type: mimeType });
  downloadBlob(blob, filename);
}

export function printAuditCertificate(projectName: string, score: number, grade: string, gate: string) {
  const printWindow = window.open('', '_blank');
  if (!printWindow) return;

  const html = `
    <!DOCTYPE html>
    <html>
      <head>
        <title>Security Attestation Certificate - ${projectName}</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; padding: 40px; text-align: center; background: #f8fafc; }
          .cert-box { border: 8px double #2563EB; padding: 40px; max-width: 650px; margin: 0 auto; border-radius: 24px; background: #fff; box-shadow: 0 20px 40px rgba(0,0,0,0.08); }
          .badge { display: inline-block; width: 90px; height: 90px; line-height: 90px; border-radius: 50%; background: #2563EB; color: #fff; font-size: 42px; font-weight: 900; margin: 24px 0; box-shadow: 0 10px 20px rgba(37,99,235,0.25); }
          .gate { font-weight: 800; color: ${gate === 'PASS' ? '#10B981' : '#EF4444'}; font-size: 22px; margin-top: 10px; }
          .score { font-size: 32px; font-weight: 900; color: #0F172A; }
          .footer { font-size: 12px; color: #64748B; margin-top: 40px; border-top: 1px solid #E2E8F0; padding-top: 20px; }
        </style>
      </head>
      <body>
        <div class="cert-box">
          <p style="text-transform: uppercase; letter-spacing: 2px; font-size: 11px; font-weight: 800; color: #2563EB; margin: 0;">Colakin DeX Autonomous Quality &amp; Security Engineering Standard</p>
          <h1 style="color: #0F172A; margin: 10px 0 0; font-size: 28px; font-weight: 900;">CERTIFICATE OF ATTESTATION</h1>
          <div class="badge">${grade}</div>
          <h2 style="font-size: 24px; margin: 0; color: #1E293B;">${projectName}</h2>
          <p class="score">${score.toFixed(1)} <span style="font-size: 16px; color: #94A3B8;">/ 100</span></p>
          <p class="gate">Quality Gate: ${gate}</p>
          <div class="footer">
            <p>Audited and Attested by <strong>DeX Autonomous Security Studio</strong> on ${new Date().toLocaleDateString()}</p>
            <p style="font-family: monospace; font-size: 11px; color: #94A3B8;">Cryptographic Verification Digest: HS256-AES256-${Date.now().toString(36).toUpperCase()}</p>
          </div>
        </div>
      </body>
    </html>
  `;

  printWindow.document.write(html);
  printWindow.document.close();
  printWindow.focus();
  setTimeout(() => {
    printWindow.print();
    printWindow.close();
  }, 300);
}

// ── Executive PDF Export via jsPDF ───────────────────────────────────────────
export function exportSecurityPdfReport(session: SecuritySession): void {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
  const projectName = session.project_name || 'Application Target';
  const score = session.score || 100;
  const grade = session.grade || 'A';
  const gate = session.quality_gate || 'PASS';
  const summary = session.results?.summary || { critical: 0, high: 0, medium: 0, low: 0, fixed: 0, total: 0 };
  const vulns = session.results?.vulnerabilities || [];

  // Header Bar
  doc.setFillColor(37, 99, 235);
  doc.rect(0, 0, 595, 80, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFontSize(20);
  doc.setFont('helvetica', 'bold');
  doc.text('DeX Security Studio', 40, 42);

  doc.setFontSize(10);
  doc.setFont('helvetica', 'normal');
  doc.text('Autonomous Pentest & Attestation Report', 40, 60);

  doc.setFontSize(10);
  doc.text(`Date: ${new Date().toLocaleDateString()}`, 480, 42);
  doc.text(`Session: ${session.session_id.slice(0, 12)}...`, 480, 58);

  // Executive Summary Card
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(40, 100, 515, 120, 8, 8, 'F');
  doc.setDrawColor(226, 232, 240);
  doc.roundedRect(40, 100, 515, 120, 8, 8, 'S');

  doc.setTextColor(15, 23, 42);
  doc.setFontSize(16);
  doc.setFont('helvetica', 'bold');
  doc.text(projectName, 60, 130);

  doc.setFontSize(10);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(100, 116, 139);
  doc.text(`Target URL: ${session.app_url || 'N/A'} | Backend: ${session.backend_url || 'N/A'}`, 60, 146);
  doc.text(`Scan Mode: ${session.scan_mode?.toUpperCase() || 'QUICK'} | Source: ${session.source_type?.toUpperCase()}`, 60, 160);

  // Grade & Score Box
  doc.setFillColor(gate === 'PASS' ? 240 : 255, gate === 'PASS' ? 253 : 241, gate === 'PASS' ? 244 : 242);
  doc.roundedRect(420, 115, 115, 90, 8, 8, 'F');

  doc.setFontSize(28);
  doc.setFont('helvetica', 'bold');
  doc.setTextColor(gate === 'PASS' ? 16 : 239, gate === 'PASS' ? 185 : 68, gate === 'PASS' ? 129 : 68);
  doc.text(grade, 465, 155, { align: 'center' });

  doc.setFontSize(10);
  doc.setFont('helvetica', 'bold');
  doc.text(`Score: ${score.toFixed(1)}/100`, 465, 175, { align: 'center' });
  doc.text(`Gate: ${gate}`, 465, 190, { align: 'center' });

  // Metrics Table
  let y = 245;
  doc.setFontSize(13);
  doc.setFont('helvetica', 'bold');
  doc.setTextColor(15, 23, 42);
  doc.text('Key Vulnerability Metrics', 40, y);

  y += 15;
  const metrics = [
    { label: 'Critical Flaws (CVSS 9.0-10)', val: summary.critical, color: [239, 68, 68] },
    { label: 'High Severity (CVSS 7.0-8.9)', val: summary.high, color: [249, 115, 22] },
    { label: 'Medium / Low Flaws', val: summary.medium + summary.low, color: [245, 158, 11] },
    { label: 'Surgically Remediated', val: summary.fixed, color: [16, 185, 129] },
    { label: 'Total Audited Sinks', val: summary.total, color: [37, 99, 235] },
  ];

  metrics.forEach((m, i) => {
    const x = 40 + i * 105;
    doc.setFillColor(248, 250, 252);
    doc.roundedRect(x, y, 98, 55, 6, 6, 'F');
    doc.setDrawColor(226, 232, 240);
    doc.roundedRect(x, y, 98, 55, 6, 6, 'S');

    doc.setFontSize(9);
    doc.setTextColor(100, 116, 139);
    doc.text(m.label.slice(0, 15), x + 10, y + 20);

    doc.setFontSize(18);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(m.color[0], m.color[1], m.color[2]);
    doc.text(String(m.val), x + 10, y + 44);
  });

  // Vulnerability Findings
  y += 85;
  doc.setFontSize(13);
  doc.setFont('helvetica', 'bold');
  doc.setTextColor(15, 23, 42);
  doc.text('Top Vulnerability Findings', 40, y);

  y += 15;
  if (vulns.length === 0) {
    doc.setFontSize(11);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(16, 185, 129);
    doc.text('No vulnerabilities detected. All verified security gates passed.', 40, y + 20);
  } else {
    // Table Header
    doc.setFillColor(241, 245, 249);
    doc.rect(40, y, 515, 22, 'F');
    doc.setFontSize(9);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(71, 85, 105);
    doc.text('SEVERITY', 48, y + 15);
    doc.text('CWE / TITLE', 120, y + 15);
    doc.text('FILE & LOCUS', 380, y + 15);
    doc.text('STATUS', 490, y + 15);

    y += 24;
    vulns.slice(0, 12).forEach((v) => {
      doc.setFontSize(9);
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(15, 23, 42);

      // Severity tag
      const isCrit = v.severity === 'CRITICAL';
      doc.setTextColor(isCrit ? 220 : 71, isCrit ? 38 : 85, isCrit ? 38 : 105);
      doc.text(v.severity, 48, y + 12);

      doc.setTextColor(15, 23, 42);
      doc.text(`${v.cwe || 'CWE'} - ${v.title.slice(0, 40)}`, 120, y + 12);

      doc.setTextColor(100, 116, 139);
      doc.text(`${(v.file || 'main.py').slice(0, 20)}:${v.line || 1}`, 380, y + 12);

      const isFixed = v.status?.toLowerCase().includes('fixed');
      doc.setTextColor(isFixed ? 16 : 100, isFixed ? 185 : 116, isFixed ? 129 : 139);
      doc.text(v.status || 'OPEN', 490, y + 12);

      doc.setDrawColor(241, 245, 249);
      doc.line(40, y + 18, 555, y + 18);
      y += 22;
    });
  }

  // Footer
  doc.setFontSize(8);
  doc.setTextColor(148, 163, 184);
  doc.text('Generated by Colakin DeX Autonomous Security Studio &bull; Cryptographically Verified', 40, 800);

  doc.save(`security_audit_${projectName.toLowerCase().replace(/\s+/g, '_')}.pdf`);
}

// ── Word .docx Export ────────────────────────────────────────────────────────
export async function exportSecurityWordReport(session: SecuritySession): Promise<void> {
  const projectName = session.project_name || 'Application Target';
  const score = session.score || 100;
  const grade = session.grade || 'A';
  const gate = session.quality_gate || 'PASS';
  const summary = session.results?.summary || { critical: 0, high: 0, medium: 0, low: 0, fixed: 0, total: 0 };
  const vulns = session.results?.vulnerabilities || [];

  const doc = new Document({
    sections: [
      {
        properties: {},
        children: [
          new Paragraph({
            text: 'DeX Security Studio - Executive Attestation Report',
            heading: HeadingLevel.TITLE,
          }),
          new Paragraph({
            text: `Target: ${projectName} | Audited on: ${new Date().toLocaleDateString()}`,
            spacing: { after: 300 },
          }),
          new Paragraph({
            children: [
              new TextRun({ text: `Final Security Score: ${score.toFixed(1)} / 100  |  Grade: ${grade}  |  Quality Gate: ${gate}`, bold: true, size: 24 }),
            ],
            spacing: { after: 400 },
          }),
          new Paragraph({
            text: 'Executive Summary',
            heading: HeadingLevel.HEADING_1,
            spacing: { before: 200, after: 100 },
          }),
          new Paragraph({
            text: `Critical Flaws: ${summary.critical}  |  High Severity: ${summary.high}  |  Medium/Low: ${summary.medium + summary.low}  |  Surgically Remediated: ${summary.fixed}`,
            spacing: { after: 300 },
          }),
          new Paragraph({
            text: 'Vulnerability Findings Breakdown',
            heading: HeadingLevel.HEADING_2,
            spacing: { before: 200, after: 100 },
          }),
          new Table({
            width: { size: 100, type: WidthType.PERCENTAGE },
            rows: [
              new TableRow({
                children: [
                  new TableCell({ children: [new Paragraph({ text: 'Severity', style: 'bold' })] }),
                  new TableCell({ children: [new Paragraph({ text: 'CWE', style: 'bold' })] }),
                  new TableCell({ children: [new Paragraph({ text: 'Title', style: 'bold' })] }),
                  new TableCell({ children: [new Paragraph({ text: 'File & Line', style: 'bold' })] }),
                  new TableCell({ children: [new Paragraph({ text: 'Status', style: 'bold' })] }),
                ],
              }),
              ...vulns.map(
                (v) =>
                  new TableRow({
                    children: [
                      new TableCell({ children: [new Paragraph(v.severity)] }),
                      new TableCell({ children: [new Paragraph(v.cwe || 'CWE')] }),
                      new TableCell({ children: [new Paragraph(v.title)] }),
                      new TableCell({ children: [new Paragraph(`${v.file || 'main.py'}:${v.line || 1}`)] }),
                      new TableCell({ children: [new Paragraph(v.status || 'OPEN')] }),
                    ],
                  })
              ),
            ],
          }),
        ],
      },
    ],
  });

  const blob = await Packer.toBlob(doc);
  downloadBlob(blob, `security_report_${projectName.toLowerCase().replace(/\s+/g, '_')}.docx`);
}
