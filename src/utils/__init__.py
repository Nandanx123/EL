"""Utility modules for XAI-NIDS."""

from importlib import import_module

_EXPORTS = {
    "get_logger": ("logger", "get_logger"),
    "compute_metrics": ("metrics", "compute_metrics"),
    "print_metrics_table": ("metrics", "print_metrics_table"),
    "format_metrics_for_dashboard": ("metrics", "format_metrics_for_dashboard"),
    "ReportGenerator": ("report_generator", "ReportGenerator"),
    "generate_report": ("report_generator", "generate_report"),
    "convert_pcap": ("pcap_converter", "convert_pcap"),
    "batch_convert_pcap": ("pcap_converter", "batch_convert_pcap"),
    "mock_convert_pcap": ("pcap_converter", "mock_convert_pcap"),
}

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    """Load utility modules only when their exported functions are requested.

    This lets the packet sensor import lightweight capture code without
    importing the dashboard's pandas/scikit-learn reporting dependencies.
    """
    try:
        module_name, attribute = _EXPORTS[name]
    except KeyError as exc:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from exc
    value = getattr(import_module(f".{module_name}", __name__), attribute)
    globals()[name] = value
    return value
