export function publicationContainsDeployment(publication, workerId, versionId) {
  return publication.ackStatus === 'APPLIED' && publication.envelope?.payload?.tenants?.some(
    (tenant) => tenant.workers?.some((worker) => worker.workerId === workerId && worker.activeVersion?.versionId === versionId),
  ) === true
}
