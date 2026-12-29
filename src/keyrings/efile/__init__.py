import importlib.metadata 

__version__ =  importlib.metadata.version('keyrings.efile') 

import logging
kef_logger = logging.getLogger("keyrings.efile")

from keyrings.efile.encryptedfile import EncryptedFile
from keyrings.efile.handler import FallbackPasswordHandler
