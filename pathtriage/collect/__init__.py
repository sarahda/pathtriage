"""Collectors: the half of PathTriage that talks to a cloud account.

Everything under `collect` runs where the credentials are and produces a
snapshot. Nothing here decides anything about risk, and nothing outside here
makes a network call.
"""
