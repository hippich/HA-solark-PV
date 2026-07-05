"""SolArk Modbus Hub."""

from array import array
from datetime import datetime, timedelta
import logging
from struct import pack, unpack
import threading
import time
from urllib.parse import urlparse

import pymodbus
from pymodbus.exceptions import (
    ConnectionException,
    ModbusException,
    ModbusIOException,
    ParameterException,
)
from pymodbus.logging import Log
from voluptuous.validators import Number

from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .const import FAULT_MESSAGES, MODBUS_EXCEPTIONS

_LOGGER = logging.getLogger(__name__)

# There is another breaking change starting at pymodbus v3.4.7
# HomeAssistant switched to pymodbus v3.4.7 starting at 2025.1.
#
# Logger output printing pymodbus.__version__
# 025-01-12 19:30:14.751 INFO (ImportExecutor_0) [custom_components.solark_modbus.hub] __version__ 3.7.4

prior347 = False
pyversion = list(map(int, pymodbus.__version__.split(".")))

# _LOGGER.info("__version__ %i %i  %i",pyversion[0], pyversion[1], pyversion[2])

if hasattr(pymodbus, "__version__") and (
    ((pyversion[0] == 3) and (pyversion[1] <= 1)) or (pyversion[0] <= 2)
):
    from pymodbus.register_read_message import ReadHoldingRegistersResponse

    prior347 = True
elif hasattr(pymodbus, "__version__") and ((pyversion[0] == 3) and (pyversion[1] < 8)):
    from pymodbus.pdu.register_read_message import ReadHoldingRegistersResponse
else:
    from pymodbus.pdu.register_message import ReadHoldingRegistersResponse


# Since pymodbus BinaryPayloadDecoder is deprecated, create our own to replace it.
class BinaryPayloadDecoder:
    """A utility that helps decode payload messages from a modbus response message.

    It really is just a simple wrapper around
    the struct module, however it saves time looking up the format
    strings. What follows is a simple example::

        decoder = BinaryPayloadDecoder(payload)
        first   = decoder.decode_8bit_uint()
        second  = decoder.decode_16bit_uint()
    """

    @classmethod
    def deprecate(cls):
        """Log warning."""

    def __init__(self, payload, byteorder="<", wordorder="<"):
        """Initialize a new payload decoder.

        :param payload: The payload to decode with
        :param byteorder: The endianness of the payload
        :param wordorder: The endianness of the word (when wordcount is >= 2)
        """
        # self.deprecate()
        self._payload = payload
        self._pointer = 0x00
        self._byteorder = byteorder
        self._wordorder = wordorder

    @classmethod
    def fromRegisters(
        cls,
        registers,
        byteorder="<",
        wordorder=">",
    ):
        """Initialize a payload decoder.

        With the result of reading a collection of registers from a modbus device.

        The registers are treated as a list of 2 byte values.
        We have to do this because of how the data has already
        been decoded by the rest of the library.

        :param registers: The register results to initialize with
        :param byteorder: The Byte order of each word
        :param wordorder: The endianness of the word (when wordcount is >= 2)
        :returns: An initialized PayloadDecoder
        :raises ParameterException:
        """
        cls.deprecate()
        Log.debug("{}", registers)
        if isinstance(registers, list):  # repack into flat binary
            payload = pack(f"!{len(registers)}H", *registers)
            return cls(payload, byteorder, wordorder)
        raise ParameterException("Invalid collection of registers supplied")

    def _unpack_words(self, handle) -> bytes:
        """Unpack words based on the word order and byte order.

        # ---------------------------------------------- #
        # Unpack in to network ordered unsigned integer  #
        # Change Word order if little endian word order  #
        # Pack values back based on correct byte order   #
        # ---------------------------------------------- #
        """
        if "<" in {self._byteorder, self._wordorder}:
            handle = array("H", handle)
            if self._byteorder == "<":
                handle.byteswap()
            if self._wordorder == "<":
                handle.reverse()
            handle = handle.tobytes()
        Log.debug("handle: {}", handle)
        return handle

    def decode_8bit_uint(self):
        """Decode a 8 bit unsigned int from the buffer."""
        # self.deprecate()
        self._pointer += 1
        fstring = self._byteorder + "B"
        handle = self._payload[self._pointer - 1 : self._pointer]
        return unpack(fstring, handle)[0]

    def decode_16bit_uint(self):
        """Decode a 16 bit unsigned int from the buffer."""
        # self.deprecate()
        self._pointer += 2
        fstring = self._byteorder + "H"
        handle = self._payload[self._pointer - 2 : self._pointer]
        return unpack(fstring, handle)[0]

    def decode_32bit_uint(self):
        """Decode a 32 bit unsigned int from the buffer."""
        # self.deprecate()
        self._pointer += 4
        fstring = "I"
        handle = self._payload[self._pointer - 4 : self._pointer]
        handle = self._unpack_words(handle)
        return unpack("!" + fstring, handle)[0]

    def decode_8bit_int(self):
        """Decode a 8 bit signed int from the buffer."""
        # self.deprecate()
        self._pointer += 1
        fstring = self._byteorder + "b"
        handle = self._payload[self._pointer - 1 : self._pointer]
        return unpack(fstring, handle)[0]

    def decode_16bit_int(self):
        """Decode a 16 bit signed int from the buffer."""
        # self.deprecate()
        self._pointer += 2
        fstring = self._byteorder + "h"
        handle = self._payload[self._pointer - 2 : self._pointer]
        return unpack(fstring, handle)[0]

    def decode_32bit_int(self):
        """Decode a 32 bit signed int from the buffer."""
        # self.deprecate()
        self._pointer += 4
        fstring = "i"
        handle = self._payload[self._pointer - 4 : self._pointer]
        handle = self._unpack_words(handle)
        return unpack("!" + fstring, handle)[0]

    def decode_string(self, size=1):
        """Decode a string from the buffer.

        :param size: The size of the string to decode
        """
        # self.deprecate()
        self._pointer += size
        return self._payload[self._pointer - size : self._pointer]

    def skip_bytes(self, nbytes):
        """Skip n bytes in the buffer.

        :param nbytes: The number of bytes to skip
        """
        # self.deprecate()
        self._pointer += nbytes


class SolArkModbusHub(DataUpdateCoordinator[dict]):
    """Thread safe wrapper class for pymodbus."""

    # Maximum age of last successful reading before considering it stale (in seconds)
    MAX_DATA_AGE = 300  # 5 minutes

    # Retry configuration for transient Modbus errors
    MAX_RETRIES = 3  # Number of retry attempts per register read
    RETRY_BACKOFF_BASE = 0.5  # Base delay in seconds (0.5s, 1s, 2s)

    # Consecutive failure thresholds for log-level escalation
    FAILURE_WARN_THRESHOLD = 3  # After this many consecutive failures, log WARNING
    FAILURE_ERROR_THRESHOLD = 6  # After this many consecutive failures, log ERROR

    def __init__(
        self, hass: HomeAssistant, name: str, hostname: str, scan_interval: Number
    ) -> None:
        """Initialize the Modbus hub."""
        super().__init__(
            hass,
            _LOGGER,
            name=name,
            update_interval=timedelta(seconds=scan_interval),
        )

        self.slaveno = 1
        self.update_cnt = 0
        self.last_successful_data = {}
        self.last_successful_timestamp = None
        self._consecutive_failures = 0
        self._shutting_down = False
        self._last_cache_log_timestamp = None

        # Break the entered hostnames into its component parts.
        parsed = urlparse(f"//{hostname}")

        # There is a breaking change in pymodbus starting with version 3.0.0
        # HomeAssistant switched to pymodbus v3.1.1 starting at 2023.2.  The
        # below code makes sure that this integration will work with either version
        # of pymodbus.
        if hasattr(pymodbus, "__version__") and (pyversion[0] == 2):
            from pymodbus.client.sync import ModbusTcpClient, ModbusSerialClient
        else:
            from pymodbus.client import ModbusTcpClient, ModbusSerialClient

        # If it not a proper URL it might be a serial port.
        # This logic is tested to work with linux and windows serial port names, port numbers and slaveIDs
        # Tested URLs:
        #  192.168.2.2
        #  192.268.2.2:502
        #  192.168.2.2:502/;3
        #  192.168.2.2/;3
        #  /dev/ttyUSB0
        #  /dev/ttyUDB0/;3
        #  COM1
        #  COM1/;3
        #
        if (parsed.port is None) and (
            (parsed.hostname is None) or (parsed.hostname[0:3] == "com")
        ):
            if prior347:
                self._client = ModbusSerialClient(
                    method="rtu",
                    port=parsed.path.rstrip("/") + parsed.netloc,
                    baudrate=9600,
                    stopbits=1,
                    bytesize=8,
                    timeout=5,
                )
            else:
                self._client = ModbusSerialClient(
                    port=parsed.path.rstrip("/") + parsed.netloc,
                    baudrate=9600,
                    stopbits=1,
                    bytesize=8,
                    timeout=5,
                )
        else:
            if parsed.port is None:
                localport = 502
            else:
                localport = parsed.port

            self._client = ModbusTcpClient(
                host=parsed.hostname, port=localport, timeout=5
            )

        # See if a valid, non-default slave number was specified
        if (parsed.params.isdigit()) and (int(parsed.params) < 256):
            self.slaveno = int(parsed.params)

        # Make a connection request since for some reasons pymodbus v3.5.0 no longer automatically does this for us.
        # Looks like it is fixed in v3.5.2 but who wants to wait.
        self._client.connect()

        self._lock = threading.Lock()
        self.inverter_data: dict = {}
        self.data: dict = {}

    @callback
    def async_remove_listener(self, update_callback: CALLBACK_TYPE) -> None:
        """Remove data update listener."""
        super().async_remove_listener(update_callback)

        # No listeners left then close connection
        if not self._listeners:
            self.close()

    def close(self) -> None:
        """Disconnect client."""
        with self._lock:
            self._client.close()

    def _reconnect(self) -> None:
        """Close and re-establish the Modbus connection."""
        try:
            self._client.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self._client.connect()
        except Exception:  # noqa: BLE001
            _LOGGER.debug("Reconnect to inverter failed")

    def _read_holding_registers(
        self, unit, address, count
    ) -> ReadHoldingRegistersResponse:
        """Read holding registers with automatic retry and exponential backoff.

        Retries up to MAX_RETRIES times for transient errors (connection drops,
        I/O errors, timeouts). Only logs at WARNING level after all retries are
        exhausted. Individual retry attempts are logged at DEBUG level to avoid
        spamming the log with transient issues.
        """
        last_error = None
        last_error_msg = None

        for attempt in range(1, self.MAX_RETRIES + 1):
            with self._lock:
                try:
                    # pymodbus v3.8.3 seems to have changed to force keyword arguments.
                    if hasattr(pymodbus, "__version__") and (pyversion[0] == 2):
                        result = self._client.read_holding_registers(
                            address, count, unit
                        )
                    # pymodbus v3.10 changed keyword slave to device_id.
                    elif (
                        hasattr(pymodbus, "__version__")
                        and (pyversion[0] == 3)
                        and (pyversion[1] < 10)
                    ):
                        result = self._client.read_holding_registers(
                            address, count=count, slave=unit
                        )
                    else:
                        result = self._client.read_holding_registers(
                            address, count=count, device_id=unit
                        )

                    if result.isError():
                        code = getattr(result, "exception_code", None)
                        if code:
                            last_error_msg = MODBUS_EXCEPTIONS.get(
                                code, f"Unknown Modbus exception: {code}"
                            )
                        else:
                            last_error_msg = str(result)
                        last_error = None
                        # Modbus-level errors (e.g. illegal address) are not
                        # transient — don't retry them.
                        if code and code not in (0x04, 0x06, 0x0B, 0x0C):
                            break
                    else:
                        # Success
                        return result

                except (ModbusIOException, ConnectionException, ModbusException) as e:
                    last_error = e
                    last_error_msg = self._format_exception_message(e)
                except OSError as e:
                    last_error = e
                    last_error_msg = f"Connection OS error: {e}"

            # If we get here, the attempt failed. Log at DEBUG and backoff before retry.
            if attempt < self.MAX_RETRIES:
                backoff = self.RETRY_BACKOFF_BASE * (2 ** (attempt - 1))
                _LOGGER.debug(
                    "Modbus read registers %d-%d attempt %d/%d failed: %s. "
                    "Retrying in %.1fs",
                    address,
                    address + count - 1,
                    attempt,
                    self.MAX_RETRIES,
                    last_error_msg,
                    backoff,
                )
                time.sleep(backoff)
                # Reconnect before retrying on connection-type errors
                if isinstance(
                    last_error, (ConnectionException, OSError)
                ):
                    self._reconnect()

        # All retries exhausted — log at WARNING (not ERROR; the caller decides
        # whether this is fatal based on how many consecutive update cycles fail).
        _LOGGER.warning(
            "Modbus read registers %d-%d failed after %d attempts: %s",
            address,
            address + count - 1,
            self.MAX_RETRIES,
            last_error_msg,
        )
        return self._make_error_result(last_error_msg)

    @staticmethod
    def _format_exception_message(exception) -> str:
        """Format a Modbus exception into a concise message string."""
        if isinstance(exception, ModbusIOException):
            return f"I/O error: {exception}"
        if isinstance(exception, ConnectionException):
            return f"Connection error: {exception}"
        if isinstance(exception, ModbusException):
            return f"Modbus exception: {exception}"
        return f"Unexpected error: {exception}"

    @staticmethod
    def _make_error_result(error_msg) -> ReadHoldingRegistersResponse:
        """Create a synthetic error ReadHoldingRegistersResponse."""
        result = ReadHoldingRegistersResponse(0)
        result.isError = lambda: True
        result.error_message = ModbusException(error_msg)
        return result

    def _use_cached_or_empty(self) -> dict:
        """Return cached data if fresh enough, otherwise an error placeholder.

        Log messages are throttled: the "using cached values" message is only
        emitted once per 60 seconds to avoid flooding the log during extended
        outages. The severity escalates based on consecutive failure count.
        """
        if (
            self.last_successful_data
            and self.last_successful_timestamp
            and (
                datetime.now() - self.last_successful_timestamp
            ).total_seconds()
            < self.MAX_DATA_AGE
        ):
            age = (datetime.now() - self.last_successful_timestamp).total_seconds()
            now = datetime.now()
            # Throttle: only log this message at most once per 60 seconds
            if (
                self._last_cache_log_timestamp is None
                or (now - self._last_cache_log_timestamp).total_seconds() >= 60
            ):
                self._last_cache_log_timestamp = now
                if self._consecutive_failures >= self.FAILURE_ERROR_THRESHOLD:
                    _LOGGER.error(
                        "Using cached values (%.0fs old) — %d consecutive "
                        "update failures",
                        age,
                        self._consecutive_failures,
                    )
                elif self._consecutive_failures >= self.FAILURE_WARN_THRESHOLD:
                    _LOGGER.warning(
                        "Using cached values (%.0fs old) — %d consecutive "
                        "update failures",
                        age,
                        self._consecutive_failures,
                    )
                else:
                    _LOGGER.debug(
                        "Using cached values (%.0fs old) due to transient error",
                        age,
                    )
            return self.last_successful_data

        _LOGGER.error(
            "No recent valid data available (last successful read: %s)",
            self.last_successful_timestamp.strftime("%Y-%m-%d %H:%M:%S")
            if self.last_successful_timestamp
            else "never",
        )
        return {"faultmsg": "Communication lost with inverter"}

    async def _async_update_data(self) -> dict:
        """Read the data from the inverter and return it as a dictionary.

        Handles transient errors gracefully:
        - RuntimeError from executor shutdown is silently handled (HA is stopping).
        - Connection errors are counted; log severity escalates with consecutive
          failures (DEBUG -> WARNING -> ERROR).
        - Successful reads reset the consecutive failure counter.
        """
        realtime_data = {}
        try:
            if not self.inverter_data:  # Inverter serial number is only fetched once
                self.inverter_data = await self.hass.async_add_executor_job(
                    self.read_modbus_inverter_data
                )
            # Read realtime data
            realtime_data = await self.hass.async_add_executor_job(
                self.read_modbus_realtime_data
            )
            if realtime_data:
                # Success — reset failure tracking
                if self._consecutive_failures > 0:
                    _LOGGER.info(
                        "SolArk communication restored after %d failed update(s)",
                        self._consecutive_failures,
                    )
                self._consecutive_failures = 0
                self._last_cache_log_timestamp = None
            else:
                self._consecutive_failures += 1
                realtime_data = self._use_cached_or_empty()
        except RuntimeError as e:
            # "Executor shutdown has been called" — HA is shutting down.
            # This is expected and not worth an error log.
            if "shutdown" in str(e).lower() or "closed" in str(e).lower():
                _LOGGER.debug(
                    "SolArk update skipped — Home Assistant is shutting down"
                )
                self._shutting_down = True
                return {**self.inverter_data, **(self.last_successful_data or {})}
            # Genuine RuntimeError — treat like unexpected
            self._consecutive_failures += 1
            _LOGGER.warning("Runtime error during SolArk update: %s", e)
            realtime_data = self._use_cached_or_empty()
        except OSError as e:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.FAILURE_WARN_THRESHOLD:
                _LOGGER.warning(
                    "Connection error during update (%d consecutive failures): %s",
                    self._consecutive_failures,
                    e,
                )
            else:
                _LOGGER.debug("Transient connection error during update: %s", e)
            realtime_data = self._use_cached_or_empty()
        except Exception:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.FAILURE_WARN_THRESHOLD:
                _LOGGER.exception(
                    "Unexpected error fetching SolArk data (%d consecutive failures)",
                    self._consecutive_failures,
                )
            else:
                _LOGGER.debug(
                    "Transient error fetching SolArk data (attempt %d)",
                    self._consecutive_failures,
                    exc_info=True,
                )
            realtime_data = self._use_cached_or_empty()

        return {**self.inverter_data, **realtime_data}

    def read_modbus_inverter_data(self) -> dict:
        """Read the inverter data and return it as a dictionary."""
        inverter_data = self._read_holding_registers(
            unit=self.slaveno, address=3, count=5
        )

        if inverter_data.isError():
            # Already logged with context by _read_holding_registers
            return {}

        data = {}
        decoder = BinaryPayloadDecoder.fromRegisters(
            inverter_data.registers, byteorder=">"
        )

        data["sn"] = decoder.decode_string(10).decode("ascii")

        return data

    def read_modbus_realtime_data(self) -> dict:
        """Read the real-time data from the inverter and return it as a dictionary."""

        # Empty dictionary is returned if errors prevented the reading of any data
        data = {}
        updated = False

        realtime_data = self._read_holding_registers(
            unit=self.slaveno, address=60, count=21
        )
        if not realtime_data.isError():
            decoder = BinaryPayloadDecoder.fromRegisters(
                realtime_data.registers, byteorder=">", wordorder="<"
            )

            data["dailyinv_e"] = decoder.decode_16bit_int() / 10.0
            decoder.skip_bytes(4)
            data["totalgrid_e"] = decoder.decode_32bit_int() / 10.0
            decoder.skip_bytes(10)
            data["daybattc_e"] = decoder.decode_16bit_uint() / 10.0
            data["daybattd_e"] = decoder.decode_16bit_uint() / 10.0
            decoder.skip_bytes(8)
            data["dailygridbuy_e"] = decoder.decode_16bit_uint() / 10.0
            data["dailygridsell_e"] = decoder.decode_16bit_uint() / 10.0
            decoder.skip_bytes(2)
            data["gridfreq"] = decoder.decode_16bit_uint() / 100.0
            updated = True

        realtime_data = self._read_holding_registers(
            unit=self.slaveno, address=84, count=8
        )
        if not realtime_data.isError():
            decoder = BinaryPayloadDecoder.fromRegisters(
                realtime_data.registers, byteorder=">", wordorder="<"
            )

            data["dailyload_e"] = (
                decoder.decode_16bit_uint() / 10.0
            )  # R84 power through the breaker labeled "Load" on the inverter
            data["totalload_e"] = (
                decoder.decode_32bit_uint() / 10.0
            )  # R85 power through the breaker labeled "Load" on the inverter
            decoder.skip_bytes(6)
            data["dchstempc"] = (decoder.decode_16bit_uint() - 1000) / 10.0
            data["achstempc"] = (decoder.decode_16bit_uint() - 1000) / 10.0
            updated = True

        realtime_data = self._read_holding_registers(
            unit=self.slaveno, address=96, count=21
        )
        if not realtime_data.isError():
            decoder = BinaryPayloadDecoder.fromRegisters(
                realtime_data.registers, byteorder=">", wordorder="<"
            )

            data["totalinv_e"] = decoder.decode_32bit_int() / 10.0  # R98
            decoder.skip_bytes(10)

            flt = decoder.decode_32bit_uint()  # R103
            flt = flt + decoder.decode_32bit_uint() * 2**32

            data["faultmsg"] = self.translate_fault_code_to_messages(
                flt, FAULT_MESSAGES
            )
            decoder.skip_bytes(2)

            data["dailypv_e"] = decoder.decode_16bit_uint() / 10.0
            data["pv1_v"] = decoder.decode_16bit_uint() / 10.0
            data["pv1_c"] = decoder.decode_16bit_uint() / 10.0
            data["pv2_v"] = decoder.decode_16bit_uint() / 10.0
            data["pv2_c"] = decoder.decode_16bit_uint() / 10.0
            data["pv3_v"] = decoder.decode_16bit_uint() / 10.0
            data["pv3_c"] = decoder.decode_16bit_uint() / 10.0
            updated = True

        realtime_data = self._read_holding_registers(
            unit=self.slaveno, address=150, count=21
        )
        if not realtime_data.isError():
            decoder = BinaryPayloadDecoder.fromRegisters(
                realtime_data.registers, byteorder=">"
            )

            data["gridl1n_v"] = decoder.decode_16bit_uint() / 10.0  # R150
            data["gridl2n_v"] = decoder.decode_16bit_uint() / 10.0
            data["gridl1l2_v"] = decoder.decode_16bit_uint() / 10.0
            data["gridrelay_v"] = decoder.decode_16bit_uint() / 10.0
            data["invl1n_v"] = decoder.decode_16bit_uint() / 10.0
            data["invl2n_v"] = decoder.decode_16bit_uint() / 10.0
            data["invl1l2_v"] = decoder.decode_16bit_uint() / 10.0
            data["loadl1n_v"] = decoder.decode_16bit_uint() / 10.0
            data["loadl2n_v"] = decoder.decode_16bit_uint() / 10.0
            decoder.skip_bytes(2)
            data["gridl1_c"] = decoder.decode_16bit_int() / 100.0  # R160
            data["gridl2_c"] = decoder.decode_16bit_int() / 100.0
            data["extlmtl1_c"] = decoder.decode_16bit_int() / 100.0
            data["extlmtl2_c"] = decoder.decode_16bit_int() / 100.0
            data["invl1_c"] = decoder.decode_16bit_int() / 100.0
            data["invl2_c"] = decoder.decode_16bit_int() / 100.0
            data["gen_p"] = decoder.decode_16bit_int()
            data["gridl1_p"] = decoder.decode_16bit_int()
            data["gridl2_p"] = decoder.decode_16bit_int()
            data["grid_p"] = decoder.decode_16bit_int()
            data["gridlmtl1_p"] = decoder.decode_16bit_int()  # R170
            updated = True

        realtime_data = self._read_holding_registers(
            unit=self.slaveno, address=171, count=18
        )
        if not realtime_data.isError():
            decoder = BinaryPayloadDecoder.fromRegisters(
                realtime_data.registers, byteorder=">"
            )

            data["gridlmtl2_p"] = decoder.decode_16bit_int()  # R171
            data["gridext_p"] = decoder.decode_16bit_int()
            data["invl1_p"] = decoder.decode_16bit_int()
            data["invl2_p"] = decoder.decode_16bit_int()
            data["inv_p"] = decoder.decode_16bit_int()
            data["loadl1_p"] = decoder.decode_16bit_int()
            data["loadl2_p"] = decoder.decode_16bit_int()
            data["load_p"] = decoder.decode_16bit_int()
            data["loadl1_c"] = decoder.decode_16bit_int() / 100.0
            data["loadl2_c"] = decoder.decode_16bit_int() / 100.0
            data["genl1l2_v"] = decoder.decode_16bit_uint() / 10.0  # R181
            data["batttempc"] = (decoder.decode_16bit_uint() - 1000) / 10.0
            data["batt_v"] = decoder.decode_16bit_uint() / 100.0
            data["batt_soc"] = decoder.decode_16bit_uint()
            decoder.skip_bytes(2)
            pv1_p = decoder.decode_16bit_uint()
            pv2_p = decoder.decode_16bit_uint()
            pv3_p = decoder.decode_16bit_uint()
            data["pv1_p"] = pv1_p
            data["pv2_p"] = pv2_p
            data["pv3_p"] = pv3_p
            data["pv_p"] = pv1_p + pv2_p + pv3_p
            updated = True

        realtime_data = self._read_holding_registers(
            unit=self.slaveno, address=190, count=6
        )
        if not realtime_data.isError():
            decoder = BinaryPayloadDecoder.fromRegisters(
                realtime_data.registers, byteorder=">"
            )

            data["batt_p"] = decoder.decode_16bit_int()  # R190
            data["batt_c"] = decoder.decode_16bit_int() / 100.0
            decoder.skip_bytes(4)
            data["grid_rly"] = "Closed" if decoder.decode_16bit_int() == 1 else "Open"
            updated = True

        # If there was no response to any read request then return no data.
        if not updated:
            return {}

        # Update the counter
        self.update_cnt = self.update_cnt + 1
        if self.update_cnt >= 65535:
            self.update_cnt = 0

        data["update_cnt"] = self.update_cnt

        # Store this successful reading
        self.last_successful_data = data.copy()
        self.last_successful_timestamp = datetime.now()
        return data

    def translate_fault_code_to_messages(
        self, fault_code: int, fault_messages: dict
    ) -> dict:
        """Translate a fault code into a list of human-readable fault messages.

        Args:
            fault_code: The integer fault code from the device.
            fault_messages: A mapping of fault bit values to message strings.

        Returns:
            A list of fault message strings, or a string describing unknown faults.
        """
        messages = []
        if not fault_code:
            messages.append("No Faults")
            return messages

        for code in fault_messages:
            if fault_code & code:
                messages.append(fault_messages[code])

        # In case a bit is set that we do not understand
        if not messages:
            messages = "Fault Code: " + hex(fault_code)

        return messages
