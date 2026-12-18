package approov

import "errors"

// TOKEN ERROR
var errNO_TOKEN = errors.New("NO_TOKEN")
var errFAIL = errors.New("FAIL")
var errINVALID_SIG = errors.New("INVALID_SIG")
var errINVALID_ALG = errors.New("INVALID_ALG")
var errEXPIRED = errors.New("EXPIRED")
var errINAVALID_CLAIM = errors.New("INVALID_CLAIM")
var errNO_KID = errors.New("NO_KID")

// TOKEN BINDING
var errINVALID = errors.New("INVALID")

// INSTALL MESSAGE SIGNING
var errMISSING_IPK = errors.New("NO_IPK")
var errSIGNATURE_MISSING = errors.New("NO_SIGNATURE")

// ACCOUNT MESSAGE SIGNING
var errMSKID_MISSING = errors.New("NO_MSKID")
var errDID_MISSING = errors.New("NO_DID")

// CONTENT DIGEST
var errCONTENT_MISSING = errors.New("NO_CONTENT")
