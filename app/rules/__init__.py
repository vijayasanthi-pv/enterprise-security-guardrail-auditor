from app.rules.s3_rules import S3PublicBucketRule, S3EncryptionMissingRule
from app.rules.sg_rules import SSHOpenRule, RDPOpenRule, AllPortsOpenRule
from app.rules.iam_rules import IAMWildcardActionRule, IAMWildcardResourceRule
from app.rules.rds_rules import RDSPubliclyAccessibleRule
from app.rules.ebs_rules import EBSEncryptionDisabledRule
from app.rules.secrets_rules import HardcodedSecretsRule

ALL_RULES = [
    S3PublicBucketRule(),
    S3EncryptionMissingRule(),
    SSHOpenRule(),
    RDPOpenRule(),
    AllPortsOpenRule(),
    IAMWildcardActionRule(),
    IAMWildcardResourceRule(),
    RDSPubliclyAccessibleRule(),
    EBSEncryptionDisabledRule(),
    HardcodedSecretsRule(),
]
