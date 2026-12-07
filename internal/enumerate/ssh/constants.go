package ssh

import (
	commonprotocolfern "github.com/Method-Security/networkscan/generated/go/common/protocol"
)

// Recognized wire names from https://www.iana.org/assignments/ssh-parameters/
// and https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.
// Extension markers are excluded; legacy enum values are retained in the schema only.
var (
	commonKeyExchangeAlgos = map[string]commonprotocolfern.KeyExchangeAlgorithm{
		"sntrup761x25519-sha512@openssh.com":   "SNTRUP761_X25519_SHA512_OPENSSH",
		"sntrup761x25519-sha512":               "SNTRUP761_X25519_SHA512",
		"mlkem768x25519-sha256":                "MLKEM768_X25519_SHA256",
		"curve25519-sha256":                    "CURVE25519_SHA256",
		"curve25519-sha256@libssh.org":         "CURVE25519_SHA256_LIBSSH",
		"curve448-sha512":                      "CURVE448_SHA512",
		"ecdh-sha2-nistp256":                   "ECDH_SHA2_NISTP256",
		"ecdh-sha2-nistp384":                   "ECDH_SHA2_NISTP384",
		"ecdh-sha2-nistp521":                   "ECDH_SHA2_NISTP521",
		"diffie-hellman-group-exchange-sha1":   "DIFFIE_HELLMAN_GROUP_EXCHANGE_SHA1",
		"diffie-hellman-group-exchange-sha256": "DIFFIE_HELLMAN_GROUP_EXCHANGE_SHA256",
		"diffie-hellman-group1-sha1":           "DIFFIE_HELLMAN_GROUP1_SHA1",
		"diffie-hellman-group14-sha1":          "DIFFIE_HELLMAN_GROUP14_SHA1",
		"diffie-hellman-group14-sha256":        "DIFFIE_HELLMAN_GROUP14_SHA256",
		"diffie-hellman-group15-sha512":        "DIFFIE_HELLMAN_GROUP15_SHA512",
		"diffie-hellman-group16-sha512":        "DIFFIE_HELLMAN_GROUP16_SHA512",
		"diffie-hellman-group17-sha512":        "DIFFIE_HELLMAN_GROUP17_SHA512",
		"diffie-hellman-group18-sha512":        "DIFFIE_HELLMAN_GROUP18_SHA512",
	}
	commonHostKeyAlgos = map[string]commonprotocolfern.HostKeyAlgorithm{
		"ssh-dss":             "SSH_DSS",
		"ssh-rsa":             "SSH_RSA",
		"ssh-ed25519":         "SSH_ED25519",
		"ssh-ed448":           "SSH_ED448",
		"rsa-sha2-256":        "RSA_SHA2_256",
		"rsa-sha2-512":        "RSA_SHA2_512",
		"ecdsa-sha2-nistp256": "ECDSA_SHA2_NISTP256",
		"ecdsa-sha2-nistp384": "ECDSA_SHA2_NISTP384",
		"ecdsa-sha2-nistp521": "ECDSA_SHA2_NISTP521",
	}
	commonCiphers = map[string]commonprotocolfern.CipherAlgorithm{
		"chacha20-poly1305@openssh.com": "CHACHA20_POLY1305_OPENSSH",
		"aes128-ctr":                    "AES_128_CTR",
		"aes192-ctr":                    "AES_192_CTR",
		"aes256-ctr":                    "AES_256_CTR",
		"aes128-cbc":                    "AES_128_CBC",
		"aes192-cbc":                    "AES_192_CBC",
		"aes256-cbc":                    "AES_256_CBC",
		"aes128-gcm@openssh.com":        "AES_128_GCM_OPENSSH",
		"aes256-gcm@openssh.com":        "AES_256_GCM_OPENSSH",
		"3des-cbc":                      "TRIPLE_DES_CBC",
		"blowfish-cbc":                  "BLOWFISH_CBC",
	}
	commonMACs = map[string]commonprotocolfern.MacAlgorithm{
		"umac-64@openssh.com":           "UMAC_64_OPENSSH",
		"umac-128@openssh.com":          "UMAC_128_OPENSSH",
		"umac-64-etm@openssh.com":       "UMAC_64_ETM_OPENSSH",
		"umac-128-etm@openssh.com":      "UMAC_128_ETM_OPENSSH",
		"hmac-sha2-256":                 "HMAC_SHA2_256",
		"hmac-sha2-512":                 "HMAC_SHA2_512",
		"hmac-sha2-256-etm@openssh.com": "HMAC_SHA2_256_ETM_OPENSSH",
		"hmac-sha2-512-etm@openssh.com": "HMAC_SHA2_512_ETM_OPENSSH",
		"hmac-sha1":                     "HMAC_SHA1",
		"hmac-sha1-96":                  "HMAC_SHA1_96",
		"hmac-sha1-etm@openssh.com":     "HMAC_SHA1_ETM_OPENSSH",
		"hmac-md5":                      "HMAC_MD5",
		"hmac-md5-96":                   "HMAC_MD5_96",
		"hmac-ripemd160":                "HMAC_RIPEMD160",
	}
)
