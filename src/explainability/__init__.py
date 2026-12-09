"""Explainability helpers; LIME exports are optional when LIME is not installed."""

from src.explainability import shap_explainer  # noqa: F401
from src.explainability.shap_explainer import (
    build_explainer,
    explain as shap_explain,
    explain_single as shap_explain_single,
)
from src.explainability.waterfall import plot_waterfall
from src.explainability.summary_plot import (
    plot_beeswarm,
    plot_bar,
    plot_dependence,
)

__all__ = [
    "shap_explainer",
    "build_explainer",
    "shap_explain",
    "shap_explain_single",
    "plot_waterfall",
    "plot_beeswarm",
    "plot_bar",
    "plot_dependence",
]

try:
    from src.explainability import lime_explainer  # noqa: F401
    from src.explainability.lime_explainer import (
        LimeExplainer,
        explain as lime_explain,
        explain_single as lime_explain_single,
        make_keras_predict_fn,
    )
except ModuleNotFoundError as exc:
    if exc.name not in {"lime", "lime.lime_tabular"}:
        raise
    lime_explainer = None
else:
    __all__.extend([
        "lime_explainer",
        "LimeExplainer",
        "lime_explain",
        "lime_explain_single",
        "make_keras_predict_fn",
    ])
