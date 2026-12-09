// Package installproxy is the local HTTPS proxy a fastvuln wrapper starts
// for the lifetime of one command. A package manager run behind it asks the
// registry for every file through the proxy; the proxy forwards everything
// except the download of a package version the caller's Decider refuses,
// which it answers with 403.
//
// Only the hosts it is configured with are intercepted: for those the proxy
// terminates TLS with a leaf certificate signed by a certificate authority
// made for this one command (see Authority). Every other host is a blind
// tunnel: the bytes pass untouched and the client verifies the real
// certificate itself.
//
// The proxy listens on loopback and serves the command it was started for
// only: a client has to send the secret that is in the proxy URL of that
// command's environment (see Proxy.URL).
//
// It is an additional check, not a boundary. What it does not see is listed
// on Proxy and pinned by the tests named TestNotSeen.
//
// The package knows nothing about vulnerability databases: the caller
// supplies the decision. ADR-0017 records the design and what was measured.
package installproxy
