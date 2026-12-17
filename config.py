import os

# Settings come from environment variables so that no credentials are committed.
# See "Connecting to Black Duck and Coverity" in the README.
blackduckBaseUrl = os.getenv("BLACKDUCK_URL", "").rstrip("/")
blackduckApiToken = os.getenv("BLACKDUCK_API_TOKEN", "")

coverityBaseUrl = os.getenv("COVERITY_URL", "").rstrip("/")
coverityUser = os.getenv("COVERITY_USER", "")
coverityKey = os.getenv("COVERITY_KEY", "")
