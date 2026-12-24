function parseVersion(value) {
  const match = /^v?([0-9]+)[.]([0-9]+)[.]([0-9]+)(?:[ -]*([a-z]+)[ .-]*([0-9]+)?)?$/i.exec(String(value || '').trim())
  if (!match) return null

  return {
    numbers: [Number(match[1]), Number(match[2]), Number(match[3])],
    prerelease: match[4]?.toLowerCase() || '',
    prereleaseNumber: Number(match[5] || 0)
  }
}

const PRERELEASE_ORDER = { alpha: 0, beta: 1, rc: 2 }

export function isVersionNewer(candidateValue, currentValue) {
  const candidate = parseVersion(candidateValue)
  const current = parseVersion(currentValue)
  if (!candidate || !current) return false

  for (let i = 0; i < candidate.numbers.length; i += 1) {
    if (candidate.numbers[i] !== current.numbers[i]) {
      return candidate.numbers[i] > current.numbers[i]
    }
  }

  if (!candidate.prerelease && !current.prerelease) return false
  if (!candidate.prerelease) return true
  if (!current.prerelease) return false

  if (candidate.prerelease !== current.prerelease) {
    const candidateOrder = PRERELEASE_ORDER[candidate.prerelease]
    const currentOrder = PRERELEASE_ORDER[current.prerelease]
    if (candidateOrder !== undefined && currentOrder !== undefined) {
      return candidateOrder > currentOrder
    }
    return candidate.prerelease.localeCompare(current.prerelease) > 0
  }

  return candidate.prereleaseNumber > current.prereleaseNumber
}
