export function historicalRunPassed(run, test) {
  return run.status === 0 && (run.stdout ?? '').includes(`${test} ... ok`)
}
export function historicalMutationDetected(run, test, marker) {
  const output = `${run.stdout ?? ''}${run.stderr ?? ''}`
  return run.status === 101 && output.includes(`${test} ... FAILED`) && output.includes(marker)
}
