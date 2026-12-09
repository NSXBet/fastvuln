package datasource

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// HTTPResource implements the conditional HTTP part of a Feed.
type HTTPResource struct {
	URL    string
	Client *http.Client
}

// HTTPStatusError reports a failed feed request without including the URL
// or response body.
type HTTPStatusError struct{ Code int }

func (e *HTTPStatusError) Error() string { return fmt.Sprintf("feed HTTP %d", e.Code) }

// ResourceURL returns the exact URL used for conditional requests.
func (h HTTPResource) ResourceURL() string { return h.URL }

// Fetch requests the resource, without reusing its validator for any redirect.
func (h HTTPResource) Fetch(ctx context.Context, validator string) (FetchResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.URL, nil)
	if err != nil {
		return FetchResult{}, err
	}
	if validator != "" {
		req.Header.Set("If-None-Match", validator)
	}
	base := h.Client
	if base == nil {
		base = http.DefaultClient
	}
	client := *base
	redirected := false
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if !sameHTTPOrigin(req.URL, next.URL) {
			return fmt.Errorf("cross-origin feed redirect refused")
		}
		redirected = true
		next.Header.Del("If-None-Match")
		if base.CheckRedirect != nil {
			err := base.CheckRedirect(next, via)
			next.Header.Del("If-None-Match")
			return err
		}
		if len(via) >= 10 {
			return fmt.Errorf("too many feed redirects")
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		// A redirect's ETag describes its target, not the requested URL.
		var next string
		if !redirected {
			next = resp.Header.Get("ETag")
		}
		return FetchResult{Body: resp.Body, Validator: next}, nil
	case http.StatusNotModified:
		resp.Body.Close()
		if redirected || validator == "" {
			return FetchResult{}, fmt.Errorf("unexpected unconditional HTTP 304")
		}
		return FetchResult{NotModified: true}, nil
	default:
		resp.Body.Close()
		return FetchResult{}, &HTTPStatusError{Code: resp.StatusCode}
	}
}

func sameHTTPOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if u.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}
