import uvicorn

from .app import create_app
from .config import PlatformSettings

if __name__ == "__main__":
    platform = PlatformSettings()
    # Always local: there is no TLS, and the accounts are demo accounts.
    uvicorn.run(create_app(platform=platform), host="127.0.0.1", port=platform.port, server_header=False)
