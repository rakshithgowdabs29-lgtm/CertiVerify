from typing import Optional
from pydantic import BaseModel, Field

class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50); name: str = Field(..., min_length=1, max_length=120); email: str = Field(..., min_length=5, max_length=160); password: str = Field(..., min_length=6, max_length=128); company_or_college: str = Field(..., min_length=1, max_length=160); role: Optional[str] = 'reviewer'

class LoginRequest(BaseModel):
    identifier: str = Field(..., min_length=1, max_length=160); password: str = Field(..., min_length=1, max_length=128)

class SendOtpRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)

class ResetPasswordRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=160); otp: str = Field(..., min_length=4, max_length=10); new_password: str = Field(..., min_length=6, max_length=128)

class BatchSignRequest(BaseModel):
    decision: str = Field(..., pattern='^(APPROVED|HOLD)$'); reason: str = Field(..., min_length=2, max_length=600); actor: Optional[str] = None; role: Optional[str] = 'reviewer'

class SpecRuleCreateRequest(BaseModel):
    standard: str = Field(..., min_length=2, max_length=80); material_keyword: str = Field(default='*', max_length=120); parameter_name: str = Field(..., min_length=2, max_length=120); min_value: Optional[float] = None; max_value: Optional[float] = None; unit: str = Field(default='', max_length=30); actor: Optional[str] = None

