import { execSync } from "node:child_process";

function currentCommit() {
	// Set by GitHub Actions; fall back to the local checkout.
	if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA;
	try {
		return execSync("git rev-parse HEAD", {
			stdio: ["ignore", "pipe", "ignore"],
		})
			.toString()
			.trim();
	} catch {
		return "";
	}
}

/** When and from which commit this copy of the site was built. */
export const build = {
	commit: currentCommit(),
	time: new Date(),
};
