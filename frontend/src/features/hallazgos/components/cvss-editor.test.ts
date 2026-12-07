import { describe, expect, it } from 'vitest'
import { calcCvss31, stringToVector, roundup31 } from './cvss-editor'

// Puntajes de referencia de la calculadora oficial de FIRST (CVSS v3.1).
const REFERENCIA: [string, number][] = [
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 7.5],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', 5.3],
  ['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8],
  ['CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 4.6],
  ['CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:N', 7.7],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0],
]

describe('calcCvss31', () => {
  for (const [vector, esperado] of REFERENCIA) {
    it(`${vector} = ${esperado}`, () => {
      expect(calcCvss31(stringToVector(vector)!)).toBe(esperado)
    })
  }
})

describe('roundup31', () => {
  it('no sube de más por el punto flotante', () => {
    expect(roundup31(4.00000000001)).toBe(4.0)
    expect(roundup31(4.02)).toBe(4.1)
  })
})
