import test from 'node:test'
import assert from 'node:assert/strict'
import { isVersionNewer } from '../src/utils/versionCompare.js'

test('a newer upstream base version is not announced when behind the CFSM Plus version', () => {
  assert.equal(isVersionNewer('2.8.8 Beta3', '2.9.0'), false)
})

test('a higher release version is detected', () => {
  assert.equal(isVersionNewer('2.9.1', '2.9.0'), true)
})

test('a stable release is newer than a prerelease of the same version', () => {
  assert.equal(isVersionNewer('2.9.0', '2.9.0 Beta3'), true)
  assert.equal(isVersionNewer('2.9.0 Beta3', '2.9.0'), false)
})

test('invalid or equal versions are not reported as updates', () => {
  assert.equal(isVersionNewer('2.9.0', '2.9.0'), false)
  assert.equal(isVersionNewer('unknown', '2.9.0'), false)
})
