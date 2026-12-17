"""Shared click plumbing for the ``--content-collision-policy`` option.

All ecosystem publishers expose the same flag with identical validation
and error wording; each validates against its own supported set from
:mod:`slan_cuan.pulp.constants`. ``skip-transitive`` is Python-only, so
the non-Python publishers reject it with an explicit message instead of
the generic "is not one of" Choice error.
"""

from __future__ import annotations

import click

from slan_cuan.pulp.constants import (
    COLLISION_POLICY_ERROR,
    COLLISION_POLICY_SKIP_TRANSITIVE,
)


class SupportedCollisionPolicy(click.Choice):
    """Choice that calls out Python-only policy values explicitly."""

    def convert(
        self,
        value: object,
        param: click.Parameter | None,
        ctx: click.Context | None,
    ) -> str:
        """Return the chosen policy, calling out Python-only values."""
        if (
            isinstance(value, str)
            and value == COLLISION_POLICY_SKIP_TRANSITIVE
            and value not in self.choices
        ):
            self.fail(
                f"'{value}' is only supported by the Python publisher",
                param,
                ctx,
            )
        return super().convert(value, param, ctx)


def collision_policy_option(
    supported: tuple[str, ...],
    env_var: str,
) -> click.Option:
    """Build the shared ``--content-collision-policy`` option.

    Args:
        supported: The ecosystem's supported policy tuple (e.g.
            ``JAVA_COLLISION_POLICIES``).
        env_var: The environment variable binding for the option.

    Returns:
        A configured click option with default ``error``.

    """
    return click.option(
        "--content-collision-policy",
        envvar=env_var,
        type=SupportedCollisionPolicy(supported),
        default=COLLISION_POLICY_ERROR,
        show_default=True,
        help=(
            "What to do when content already published to Pulp differs "
            "from this build under the same natural key: 'error' fails "
            "the publish closed (default), 'replace' overwrites the "
            "published content with this build's bytes, 'skip' keeps the "
            "published bytes and skips this build's conflicted file with "
            "a warning (counted and reported). 'skip-transitive' is only "
            "supported by the Python publisher. Identical content is "
            "always skipped regardless of policy."
        ),
    )


__all__ = [
    "SupportedCollisionPolicy",
    "collision_policy_option",
]
