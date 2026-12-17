import type { ScannedFile } from '../types/audit';
import { detectLanguage, normalizePath, shouldSkipPath } from './folderLoader';

export interface GitHubRepoRef {
  owner: string;
  repo: string;
  branch?: string;
}

interface GitHubTreeItem {
  path: string;
  type: 'blob' | 'tree';
  size?: number;
}

interface GitHubTreeResponse {
  tree: GitHubTreeItem[];
  truncated?: boolean;
}

const MAX_GITHUB_FILES = 250;
const MAX_GITHUB_FILE_BYTES = 500_000;
const FETCH_BATCH_SIZE = 10;

/**
 * Parses a GitHub URL or `owner/repo` string into owner, repo, and optional branch.
 */
export function parseGitHubUrl(input: string): GitHubRepoRef {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('Please enter a public GitHub repository URL (e.g. https://github.com/owner/repo).');
  }

  // Handle shorthand `owner/repo`
  const shorthandMatch = /^([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+?)(?:\.git)?$/.exec(trimmed);
  if (shorthandMatch) {
    return {
      owner: shorthandMatch[1],
      repo: shorthandMatch[2],
    };
  }

  let url: URL;
  try {
    url = new URL(trimmed.startsWith('http') ? trimmed : `https://${trimmed}`);
  } catch {
    throw new Error('Invalid GitHub repository URL.');
  }

  if (!/^(www\.)?github\.com$/i.test(url.hostname)) {
    throw new Error('Only github.com public repositories are supported.');
  }

  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length < 2) {
    throw new Error('GitHub URL must include both owner and repository name.');
  }

  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/, '');
  let branch: string | undefined;

  if (parts[2] === 'tree' && parts[3]) {
    branch = parts.slice(3).join('/');
  }

  return { owner, repo, branch };
}

function formatGitHubError(status: number, headers: Headers, context: string): Error {
  if (status === 404) {
    return new Error(`Repository or branch not found (${context}). Ensure the repository is public.`);
  }
  if (status === 403 || status === 429) {
    const remaining = headers.get('x-ratelimit-remaining');
    const resetEpoch = headers.get('x-ratelimit-reset');
    if (remaining === '0' || status === 429) {
      const resetNote = resetEpoch
        ? ` Rate limit resets at ${new Date(Number(resetEpoch) * 1000).toLocaleTimeString()}.`
        : '';
      return new Error(
        `GitHub unauthenticated API rate limit reached (60 req/hr).${resetNote} Upload a .zip or local folder instead.`,
      );
    }
    return new Error(`Access forbidden by GitHub (${context}).`);
  }
  return new Error(`GitHub API request failed with status ${status} (${context}).`);
}

/**
 * Fetches a public GitHub repository's text files using unauthenticated `api.github.com`
 * and `raw.githubusercontent.com` (zero API keys).
 */
export async function loadFromGitHub(repoUrl: string): Promise<{
  files: ScannedFile[];
  sourceLabel: string;
  truncated: boolean;
}> {
  const { owner, repo, branch: requestedBranch } = parseGitHubUrl(repoUrl);

  let branch = requestedBranch;
  if (!branch) {
    const repoRes = await fetch(`https://api.github.com/repos/${owner}/${repo}`);
    if (!repoRes.ok) {
      throw formatGitHubError(repoRes.status, repoRes.headers, `${owner}/${repo}`);
    }
    const repoData = (await repoRes.json()) as { default_branch?: string };
    branch = repoData.default_branch || 'main';
  }

  const treeRes = await fetch(
    `https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
  );
  if (!treeRes.ok) {
    throw formatGitHubError(treeRes.status, treeRes.headers, `${owner}/${repo}@${branch}`);
  }

  const treeData = (await treeRes.json()) as GitHubTreeResponse;
  const candidateBlobs = (treeData.tree ?? []).filter((item) => {
    if (item.type !== 'blob') return false;
    const normalized = normalizePath(item.path);
    return !shouldSkipPath(normalized, item.size) && (item.size ?? 0) <= MAX_GITHUB_FILE_BYTES;
  });

  const truncated = Boolean(treeData.truncated) || candidateBlobs.length > MAX_GITHUB_FILES;
  const selectedBlobs = candidateBlobs.slice(0, MAX_GITHUB_FILES);

  const files: ScannedFile[] = [];
  for (let i = 0; i < selectedBlobs.length; i += FETCH_BATCH_SIZE) {
    const batch = selectedBlobs.slice(i, i + FETCH_BATCH_SIZE);
    const batchResults = await Promise.all(
      batch.map(async (blob): Promise<ScannedFile | null> => {
        const path = normalizePath(blob.path);
        const encodedBranch = branch.split('/').map(encodeURIComponent).join('/');
        const encodedPath = path.split('/').map(encodeURIComponent).join('/');
        const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${encodedBranch}/${encodedPath}`;
        const res = await fetch(rawUrl);
        if (!res.ok) {
          return null;
        }
        const content = await res.text();
        if (content.includes('\u0000')) {
          return null;
        }
        return {
          path,
          content,
          language: detectLanguage(path),
        };
      }),
    );

    for (const file of batchResults) {
      if (file) {
        files.push(file);
      }
    }
  }

  return {
    files,
    sourceLabel: `github:${owner}/${repo}@${branch}`,
    truncated,
  };
}
