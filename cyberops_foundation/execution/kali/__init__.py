"""S1-E Governed Kali SSH execution — allowlisted Nmap only, zero authz bypass."""

from .adapter import NmapKaliAdapter
from .config import KaliConfigError, KaliSshConfig
from .executor import KaliExecutionCoordinator, KaliGovernedResult
from .transport import KaliExecResult, KaliSshTransport, KaliTransportError

__all__ = [
    "KaliConfigError",
    "KaliExecResult",
    "KaliExecutionCoordinator",
    "KaliGovernedResult",
    "KaliSshConfig",
    "KaliSshTransport",
    "KaliTransportError",
    "NmapKaliAdapter",
]
