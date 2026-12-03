"""Typed contract-boundary errors; diagnostic records never retain exceptions."""


class RCAContractError(ValueError):
    """An RCA contract is malformed or internally inconsistent."""


class RCAIdentityError(RCAContractError):
    """An identity projection or its declared identity is invalid."""


class RCASerializationError(RCAContractError):
    """An RCA wire payload is invalid."""


class RCALimitError(RCAContractError):
    """An RCA payload exceeds its hard byte ceiling."""
