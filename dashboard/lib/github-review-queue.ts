export const GITHUB_REVIEW_QUEUES = ["all", "pending", "verification"] as const;
export type GitHubReviewQueue = typeof GITHUB_REVIEW_QUEUES[number];

export function isGitHubReviewQueue(value: string): value is GitHubReviewQueue {
  return GITHUB_REVIEW_QUEUES.some((queue) => queue === value);
}
