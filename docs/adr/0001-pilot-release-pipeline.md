# Pilot Releases are a manual button on the existing VM

The operator needs a professional way to put a **Release** on **Pilot** without SSH and without rebuilding the cloud. We will install a GitHub Actions runner on the existing Oracle ARM VM and a **Deploy to Pilot** workflow that, when clicked, builds latest CI-green `main` on that box (`git` + Compose), accepts a few minutes of downtime, and leaves the old site up if the new build fails.

We are **not** introducing Terraform, a second environment, Kubernetes, or a container registry as the first step. Those do not replace the SSH ritual, and GitHub-hosted image builds fight Pilot's ARM CPU. Revisit a second environment or image-based deploys when a bad Release would hurt paying **Organizations**.
