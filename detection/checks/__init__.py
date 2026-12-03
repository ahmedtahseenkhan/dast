"""Check modules.

Active (each verifies before emitting a Finding):
  * sqli.SqlInjectionCheck                   — CWE-89  (error + boolean + UNION + time-blind)
  * nosql_injection.NoSqlInjectionCheck      — CWE-943 (error + boolean)
  * xpath_injection.XPathInjectionCheck      — CWE-643 (error + boolean)
  * ldap_injection.LdapInjectionCheck        — CWE-90  (error + filter differential)
  * crlf.CrlfInjectionCheck                  — CWE-113 (response header injection)
  * reflected_xss.ReflectedXssCheck          — CWE-79
  * path_traversal.PathTraversalCheck        — CWE-22
  * command_injection.CommandInjectionCheck  — CWE-78
  * ssti.SstiCheck                           — CWE-1336
  * open_redirect.OpenRedirectCheck          — CWE-601
  * oob_sqli.OobSqlInjectionCheck            — CWE-89  (blind, DB callback; needs OAST)
Flow (spans inputs + pages / identities; once per scan):
  * stored_xss.StoredXssCheck                — CWE-79  (spray inputs, sweep pages)
  * xxe.XxeCheck                             — CWE-611 (in-band file read + OOB)
  * idor.IdorCheck                           — CWE-639 (multi-identity BOLA differential)
  * dom_xss.DomXssCheck                      — CWE-79  (Playwright-confirmed execution)
Passive (inspect one crawled response; no verification pass):
  * security_headers.SecurityHeadersCheck    — CWE-693  (missing headers, cookies)
  * csp_analysis.CspAnalysisCheck            — CWE-693  (weak CSP directives)
  * sri.SriCheck                             — CWE-353  (missing SRI)
  * info_disclosure.*                        — CWE-200/209 (errors, paths, IPs, banners, phpinfo)
  * transport_security.*                     — CWE-319/598 (HTTP, mixed content, secrets in URL)
  * csrf.CsrfCheck                           — CWE-352  (state-changing form w/o token)
  * jwt_flaws.JwtFlawsCheck                  — CWE-347/613 (alg=none, weak secret, no exp)
  * deserialization.DeserializationCheck     — CWE-502 (serialized object exposed to client)
  * known_components.KnownComponentsCheck    — CWE-1035 (known-CVE version fingerprints)

Active (site-level, once per host):
  * sensitive_files.SensitiveFilesCheck      — CWE-538 (well-known sensitive paths)
  * dependencies.DependencyCheck             — CWE-1035/538/540 (lockfiles, bundled
                                               libraries, source maps → advisories)
  * cors.CorsCheck                           — CWE-942 (reflected/null/wildcard CORS)
  * host_validation.HostHeaderCheck          — CWE-16/350 (DNS rebinding, access by IP)
  * subdomain_takeover.SubdomainTakeoverCheck — CWE-16 (dangling third-party service)
  * cache_poisoning.CachePoisoningCheck       — CWE-16 (unkeyed header → cacheable reflection)
  * user_enumeration.UserEnumerationCheck    — CWE-204 (observable login discrepancy)
  * graphql.GraphqlIntrospectionCheck        — CWE-200/770 (introspection, field
                                                suggestion, query batching)

Active (site-level, DESTRUCTIVE — off unless a scan opts into destructive checks):
  * default_credentials.DefaultCredentialsCheck — CWE-1392 (default/weak creds accepted)
  * weak_lockout.WeakLockoutCheck               — CWE-307  (no lockout / anti-automation)
Active (per input, DESTRUCTIVE):
  * business_logic.BusinessLogicNumericCheck    — CWE-840  (negative/zero price or qty)
  * business_logic.BusinessLogicReuseCheck      — CWE-837  (single-use code redeemed twice)
Active (per file input):
  * file_upload.FileUploadCheck              — CWE-434 (unrestricted upload)

TODO(Phase 6+): XXE (needs XML-input discovery/OAST), IDOR/BOLA (needs multi-identity
auth). See PLAN.md §4.
"""

from __future__ import annotations

from .api_auth import ApiAuthNotEnforcedCheck
from .api_docs import ApiDocsExposureCheck
from .api_pagination import ApiPaginationLimitCheck
from .api_read_only import ApiReadOnlyWriteCheck
from .api_server_error import ApiServerErrorCheck
from .api_versions import ApiVersionSiblingCheck
from .aspx_cookieless_xss import AspxCookielessXssCheck
from .authorization import AuthorizationBypassCheck, VerticalPrivEscCheck
from .base import ActiveCheck, FlowCheck, PassiveCheck, SiteCheck
from .bopla import ExcessiveDataExposureCheck
from .business_logic import BusinessLogicNumericCheck, BusinessLogicReuseCheck
from .cache_poisoning import CachePoisoningCheck
from .client_side import ClientStorageCheck, PostMessageCheck
from .code_injection import JsCodeInjectionCheck, PhpCodeInjectionCheck
from .command_injection import CommandInjectionCheck
from .content_discovery import ContentDiscoveryCheck
from .cors import CorsCheck
from .crlf import CrlfInjectionCheck
from .csp_analysis import CspAnalysisCheck
from .csrf import CsrfCheck, CsrfTokenStrengthCheck
from .css_injection import CssInjectionCheck
from .default_credentials import DefaultCredentialsCheck
from .dependencies import DependencyCheck
from .deserialization import DeserializationCheck
from .deserialization_active import ActiveDeserializationCheck
from .dom_xss import DomRenderer, DomXssCheck
from .file_upload import FileUploadCheck
from .flash_content import FlashContentCheck
from .graphql import GraphqlInjectionCheck, GraphqlIntrospectionCheck
from .graphql_depth import GraphqlDepthLimitCheck
from .host_validation import HostHeaderCheck
from .hpp import HttpParameterPollutionCheck
from .http_methods import HttpMethodsCheck
from .identity_flows import PasswordPolicyCheck, RegistrationWeaknessCheck
from .idor import IdorCheck
from .info_disclosure import (
    ErrorMessageDisclosureCheck,
    HtmlCommentDisclosureCheck,
    InternalIpDisclosureCheck,
    PathDisclosureCheck,
    PhpInfoDisclosureCheck,
    SensitiveDataExposureCheck,
    ServerBannerCheck,
)
from .jwt_active import JwtActiveVerificationCheck
from .jwt_flaws import JwtFlawsCheck
from .known_components import KnownComponentsCheck
from .ldap_injection import LdapInjectionCheck
from .llm_app import LlmAppCheck
from .mail_injection import MailHeaderInjectionCheck
from .malformed_input import MalformedInputCheck
from .mass_assignment import MassAssignmentCheck
from .nosql_injection import NoSqlInjectionCheck
from .oob_command_injection import OobCommandInjectionCheck
from .oob_sqli import OobSqlInjectionCheck
from .open_redirect import OpenRedirectCheck
from .otp_bruteforce import OtpBruteForceCheck
from .password_reset import PasswordResetAbuseCheck
from .path_traversal import PathTraversalCheck
from .rate_limit import ApiRateLimitCheck
from .reflected_xss import ReflectedXssCheck
from .rfi import RemoteFileInclusionCheck
from .security_headers import SecurityHeadersCheck
from .sensitive_files import SensitiveFilesCheck
from .server_config import ServerConfigCheck
from .session_hygiene import SessionHygieneCheck
from .session_token_quality import SessionTokenQualityCheck
from .sqli import SqlInjectionCheck
from .sri import SriCheck
from .ssrf import SsrfCheck
from .ssti import SstiCheck
from .stored_xss import StoredXssCheck
from .subdomain_takeover import SubdomainTakeoverCheck
from .transport_security import InsecureTransportCheck, SecretInLinkCheck, SecretInUrlCheck
from .user_enumeration import UserEnumerationCheck
from .weak_lockout import WeakLockoutCheck
from .xpath_injection import XPathInjectionCheck
from .xxe import XxeCheck

__all__ = [
    "ActiveCheck",
    "VerticalPrivEscCheck",
    "AuthorizationBypassCheck",
    "ActiveDeserializationCheck",
    "ApiAuthNotEnforcedCheck",
    "ApiDocsExposureCheck",
    "ApiPaginationLimitCheck",
    "ApiReadOnlyWriteCheck",
    "ApiVersionSiblingCheck",
    "ApiServerErrorCheck",
    "ApiRateLimitCheck",
    "AspxCookielessXssCheck",
    "BusinessLogicNumericCheck",
    "BusinessLogicReuseCheck",
    "CachePoisoningCheck",
    "ClientStorageCheck",
    "PostMessageCheck",
    "CommandInjectionCheck",
    "ContentDiscoveryCheck",
    "CorsCheck",
    "CrlfInjectionCheck",
    "CspAnalysisCheck",
    "CsrfCheck",
    "CsrfTokenStrengthCheck",
    "DefaultCredentialsCheck",
    "DeserializationCheck",
    "DomRenderer",
    "DomXssCheck",
    "ErrorMessageDisclosureCheck",
    "ExcessiveDataExposureCheck",
    "FileUploadCheck",
    "FlashContentCheck",
    "FlowCheck",
    "GraphqlDepthLimitCheck",
    "GraphqlInjectionCheck",
    "GraphqlIntrospectionCheck",
    "HostHeaderCheck",
    "HtmlCommentDisclosureCheck",
    "HttpParameterPollutionCheck",
    "MalformedInputCheck",
    "MailHeaderInjectionCheck",
    "HttpMethodsCheck",
    "CssInjectionCheck",
    "IdorCheck",
    "InsecureTransportCheck",
    "InternalIpDisclosureCheck",
    "JsCodeInjectionCheck",
    "JwtActiveVerificationCheck",
    "JwtFlawsCheck",
    "DependencyCheck",
    "KnownComponentsCheck",
    "LdapInjectionCheck",
    "LlmAppCheck",
    "MassAssignmentCheck",
    "NoSqlInjectionCheck",
    "OobCommandInjectionCheck",
    "OobSqlInjectionCheck",
    "OpenRedirectCheck",
    "OtpBruteForceCheck",
    "PasswordPolicyCheck",
    "RegistrationWeaknessCheck",
    "PasswordResetAbuseCheck",
    "PassiveCheck",
    "PathDisclosureCheck",
    "PathTraversalCheck",
    "PhpCodeInjectionCheck",
    "PhpInfoDisclosureCheck",
    "ReflectedXssCheck",
    "RemoteFileInclusionCheck",
    "SecretInLinkCheck",
    "SecretInUrlCheck",
    "SecurityHeadersCheck",
    "SessionHygieneCheck",
    "SessionTokenQualityCheck",
    "SensitiveDataExposureCheck",
    "SensitiveFilesCheck",
    "ServerBannerCheck",
    "ServerConfigCheck",
    "SiteCheck",
    "SqlInjectionCheck",
    "SriCheck",
    "SsrfCheck",
    "SstiCheck",
    "StoredXssCheck",
    "SubdomainTakeoverCheck",
    "UserEnumerationCheck",
    "WeakLockoutCheck",
    "XPathInjectionCheck",
    "XxeCheck",
]
