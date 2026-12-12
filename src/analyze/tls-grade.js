// A letter grade for the TLS setup, in the spirit of the graders people already
// know: it summarises the transport, and it never hides the findings that
// produced it.

/**
 * @param {import('./tls.js').TlsProbe} probe
 * @returns {{grade: string, reasons: string[]}}
 */
export function gradeTls(probe) {
  /** @type {string[]} */
  const reasons = [];
  if (!probe || !probe.ok) {
    return { grade: 'F', reasons: ['تعذر إنشاء اتصال TLS'] };
  }

  let grade = 'A';
  const downgrade = (letter) => {
    const order = ['A', 'B', 'C', 'D', 'E', 'F'];
    if (order.indexOf(letter) > order.indexOf(grade)) grade = letter;
  };

  if (!probe.authorized) {
    downgrade('F');
    reasons.push('الشهادة غير موثوقة');
  }
  if (typeof probe.daysRemaining === 'number' && probe.daysRemaining < 0) {
    downgrade('F');
    reasons.push('الشهادة منتهية');
  } else if (typeof probe.daysRemaining === 'number' && probe.daysRemaining <= 14) {
    downgrade('B');
    reasons.push('الشهادة قربت تنتهي');
  }

  if (Array.isArray(probe.legacyProtocols) && probe.legacyProtocols.length) {
    downgrade('C');
    reasons.push('بيقبل ' + probe.legacyProtocols.join(' و '));
  }
  if (probe.protocol && /TLSv1(\.[01])?$/i.test(probe.protocol)) {
    downgrade('C');
    reasons.push('الاتفاق على ' + probe.protocol);
  }
  if (probe.cipher && /RC4|3DES|DES-CBC|NULL|EXPORT|MD5/i.test(probe.cipher)) {
    downgrade('C');
    reasons.push('حزمة تشفير ضعيفة: ' + probe.cipher);
  }
  if (probe.protocol === 'TLSv1.2') {
    downgrade('B');
    reasons.push('TLS 1.3 مش مفعّل');
  }

  if (!reasons.length) reasons.push('TLS 1.3، شهادة صالحة، ومفيش بروتوكولات قديمة');
  return { grade, reasons };
}
