"""SentinelOne v2 connector for FortiSOAR."""
from connectors.core.connector import Connector, ConnectorError, get_logger

from .client import SentinelOne
from .operations import check, run

logger = get_logger('sentinelone-v2')


class SentinelOneV2(Connector):
    def execute(self, config, operation, params, **kwargs):
        try:
            return run(config, operation, params)
        except ConnectorError as error:
            logger.error('%s: %s', operation, error)
            raise
        except Exception as error:
            logger.exception('%s failed', operation)
            raise ConnectorError('%s failed: %s: %s' % (operation, type(error).__name__, error))

    def check_health(self, config):
        return check(SentinelOne(config))
