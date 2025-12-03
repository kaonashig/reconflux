from abc import ABC, abstractmethod
from typing import Dict, Any
from urllib.parse import urlparse

class BaseModule(ABC):
    def __init__(self, target: str, args: Any):
        self.target = target
        self.args = args
        self.base_url = self._normalize_url(target)
        self.results: Dict[str, Any] = {}
        self.parsed = urlparse(self.base_url)
        self.hostname = self.parsed.netloc if self.parsed.netloc else self.parsed.path

    def _normalize_url(self, target: str) -> str:
        if not target.startswith(('http://', 'https://')):
            return 'https://' + target  # prefira https por padrão
        return target

    @abstractmethod
    def run(self) -> Dict[str, Any]:
        pass
