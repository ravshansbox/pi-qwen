export function analyzeCommits(_configuration, { commits }) {
  return commits.length ? "patch" : undefined;
}
