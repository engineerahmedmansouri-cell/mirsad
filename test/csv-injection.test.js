import test from 'node:test';
import assert from 'node:assert/strict';
import { renderCsv } from '../src/report/csv.js';

// الإيڤيدنس جاي من الصفحة اللي بتتفحص. خلية بتبدأ بـ = أو + أو - أو @ بيتعامل
// معاها الجدول كصيغة، فلازم تطلع كنص.

function resultWith(evidence) {
  return {
    findings: [
      {
        id: 'info.meta-generator',
        severity: 'high',
        category: 'other',
        title: 'عنوان',
        evidence,
        risk: '',
        verify: '',
        fix: {}
      }
    ]
  };
}

test('CSV keeps a formula-looking evidence cell as text', () => {
  for (const payload of ['=1+1', '+1', '-1', '@SUM(A1)']) {
    const dataLine = renderCsv(resultWith(payload)).trim().split('\n')[1];
    assert.ok(dataLine.includes("'" + payload), payload + ' must be prefixed');
  }
});

test('CSV leaves ordinary evidence alone', () => {
  const csv = renderCsv(resultWith('Server: nginx'));
  assert.ok(csv.includes('Server: nginx'));
  assert.ok(csv.includes("'Server") === false);
});
