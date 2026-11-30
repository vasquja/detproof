"""A detection project: its config file, its rule files and the sidecars beside them."""

from .loader import (CONFIG_NAME, GATES, IMPLEMENTED, Project, ProjectError, Rule, load,
                     schema)

__all__ = ["CONFIG_NAME", "GATES", "IMPLEMENTED", "Project", "ProjectError", "Rule", "load",
           "schema"]
