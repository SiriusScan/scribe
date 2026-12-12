package vmwarecap

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/scribe"
)

const sampleESXiResponse = `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenc="http://schemas.xmlsoap.org/soap/encoding/"
 xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
 xmlns:xsd="http://www.w3.org/2001/XMLSchema"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<soapenv:Body>
<RetrieveServiceContentResponse xmlns="urn:vim25">
<returnval>
<rootFolder type="Folder">ha-folder-root</rootFolder>
<propertyCollector type="PropertyCollector">ha-property-collector</propertyCollector>
<viewManager type="ViewManager">ViewManager</viewManager>
<about>
<name>VMware ESXi</name>
<fullName>VMware ESXi 7.0.3 build-24784741</fullName>
<vendor>VMware, Inc.</vendor>
<version>7.0.3</version>
<patchLevel>0.130</patchLevel>
<build>24784741</build>
<localeVersion>INTL</localeVersion>
<localeBuild>000</localeBuild>
<osType>vmnix-x86</osType>
<productLineId>embeddedEsx</productLineId>
<apiType>HostAgent</apiType>
<apiVersion>7.0.3.0</apiVersion>
<licenseProductName>VMware ESX Server</licenseProductName>
<licenseProductVersion>7.0</licenseProductVersion>
</about>
<sessionManager type="SessionManager">ha-sessionmgr</sessionManager>
</returnval>
</RetrieveServiceContentResponse>
</soapenv:Body>
</soapenv:Envelope>`

const sampleVCenterResponse = `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
<soapenv:Body>
<RetrieveServiceContentResponse xmlns="urn:vim25">
<returnval>
<rootFolder type="Folder">group-d1</rootFolder>
<about>
<name>VMware vCenter Server</name>
<fullName>VMware vCenter Server 7.0.3 build-24322831</fullName>
<vendor>VMware, Inc.</vendor>
<version>7.0.3</version>
<build>24322831</build>
<osType>linux-x64</osType>
<productLineId>vpx</productLineId>
<apiType>VirtualCenter</apiType>
<apiVersion>7.0.3.0</apiVersion>
<instanceUuid>0b1b10bb-c1ce-4cad-af0f-0e38d54b50a7</instanceUuid>
<licenseProductName>VMware VirtualCenter Server</licenseProductName>
<licenseProductVersion>7.0</licenseProductVersion>
</about>
</returnval>
</RetrieveServiceContentResponse>
</soapenv:Body>
</soapenv:Envelope>`

func TestParseRetrieveServiceContentResponse(t *testing.T) {
	t.Run("ESXi hostd response", func(t *testing.T) {
		about, err := ParseRetrieveServiceContentResponse([]byte(sampleESXiResponse))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if about.Name != "VMware ESXi" || about.Version != "7.0.3" || about.Build != "24784741" ||
			about.OSType != "vmnix-x86" || about.ProductLineID != "embeddedEsx" || about.APIType != "HostAgent" ||
			about.APIVersion != "7.0.3.0" || about.PatchLevel != "0.130" || about.InstanceUUIDPresent ||
			about.UnknownFieldCount != 0 {
			t.Fatalf("unexpected about: %+v", about)
		}
	})

	t.Run("vCenter response flags instanceUuid presence without exposing value", func(t *testing.T) {
		about, err := ParseRetrieveServiceContentResponse([]byte(sampleVCenterResponse))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if about.ProductLineID != "vpx" || about.APIType != "VirtualCenter" || !about.InstanceUUIDPresent {
			t.Fatalf("unexpected vCenter about: %+v", about)
		}
	})

	t.Run("SOAP Fault decoded cleanly", func(t *testing.T) {
		body := `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
<soapenv:Body>
<soapenv:Fault>
<faultcode>ServerFaultCode</faultcode>
<faultstring>Not supported</faultstring>
</soapenv:Fault>
</soapenv:Body>
</soapenv:Envelope>`
		_, err := ParseRetrieveServiceContentResponse([]byte(body))
		var fault *SOAPFaultError
		if !errors.As(err, &fault) {
			t.Fatalf("expected SOAPFaultError, got %v", err)
		}
		if fault.FaultCode != "ServerFaultCode" || fault.FaultString != "Not supported" {
			t.Fatalf("unexpected fault: %+v", fault)
		}
	})

	t.Run("missing about returns ErrMissingAbout", func(t *testing.T) {
		body := `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
<soapenv:Body>
<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><rootFolder>ha-folder-root</rootFolder></returnval></RetrieveServiceContentResponse>
</soapenv:Body>
</soapenv:Envelope>`
		_, err := ParseRetrieveServiceContentResponse([]byte(body))
		if !errors.Is(err, ErrMissingAbout) {
			t.Fatalf("expected ErrMissingAbout, got %v", err)
		}
	})

	t.Run("rejects DTD and XXE directives", func(t *testing.T) {
		body := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe "boom">]>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body/></soapenv:Envelope>`
		if _, err := ParseRetrieveServiceContentResponse([]byte(body)); err == nil {
			t.Fatal("expected DTD rejection")
		}
	})

	t.Run("rejects internalvim25 namespace", func(t *testing.T) {
		body := strings.ReplaceAll(sampleESXiResponse, `xmlns="urn:vim25"`, `xmlns="urn:internalvim25"`)
		if _, err := ParseRetrieveServiceContentResponse([]byte(body)); err == nil {
			t.Fatal("expected non-vim25 namespace rejection")
		}
	})

	t.Run("rejects duplicate about blocks and duplicate fields", func(t *testing.T) {
		dupAbout := strings.Replace(sampleESXiResponse, "</about>", "</about><about><name>Other</name></about>", 1)
		if _, err := ParseRetrieveServiceContentResponse([]byte(dupAbout)); err == nil {
			t.Fatal("expected duplicate about rejection")
		}
		dupField := strings.Replace(sampleESXiResponse, "<build>24784741</build>", "<build>24784741</build><build>999</build>", 1)
		if _, err := ParseRetrieveServiceContentResponse([]byte(dupField)); err == nil {
			t.Fatal("expected duplicate field rejection")
		}
	})

	t.Run("rejects nested elements inside about field and excessive depth", func(t *testing.T) {
		nested := strings.Replace(sampleESXiResponse, "<build>24784741</build>", "<build><inner>24784741</inner></build>", 1)
		if _, err := ParseRetrieveServiceContentResponse([]byte(nested)); err == nil {
			t.Fatal("expected nested about field rejection")
		}
		deep := strings.Repeat("<a>", maxXMLDepth+2) + strings.Repeat("</a>", maxXMLDepth+2)
		if _, err := ParseRetrieveServiceContentResponse([]byte(deep)); err == nil {
			t.Fatal("expected depth limit error")
		}
	})

	t.Run("rejects oversized body and unknown fields are counted", func(t *testing.T) {
		if _, err := ParseRetrieveServiceContentResponse(bytes.Repeat([]byte(" "), MaxResponseBytes+1)); err == nil {
			t.Fatal("expected size limit error")
		}
		extra := strings.Replace(sampleESXiResponse, "</about>", "<customTag>val</customTag></about>", 1)
		about, err := ParseRetrieveServiceContentResponse([]byte(extra))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if about.UnknownFieldCount != 1 {
			t.Fatalf("expected UnknownFieldCount=1, got %d", about.UnknownFieldCount)
		}
	})
}

func targetFromServer(t *testing.T, srv *httptest.Server, tlsEnabled bool) scribe.Target {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return scribe.Target{
		Host:     host,
		IP:       host,
		Port:     uint16(port),
		Protocol: "tcp",
		TLS:      tlsEnabled,
		State:    "open",
	}
}

func TestClientFunctionLoopbackAndControls(t *testing.T) {
	t.Run("sends one exact credential-free POST /sdk over HTTPS with self-signed TLSConfig", func(t *testing.T) {
		var requests atomic.Int64
		var gotMethod, gotPath, gotContentType, gotSOAPAction, gotAuth, gotCookie string
		var gotBody []byte

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			gotMethod = r.Method
			gotPath = r.URL.RequestURI()
			gotContentType = r.Header.Get("Content-Type")
			gotSOAPAction = r.Header.Get("SOAPAction")
			gotAuth = r.Header.Get("Authorization")
			gotCookie = r.Header.Get("Cookie")
			gotBody, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(sampleESXiResponse))
		}))
		defer srv.Close()

		client, err := New(Options{
			Timeout: 3 * time.Second,
			TLSConfig: func(string) *tls.Config {
				return &tls.Config{InsecureSkipVerify: true}
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		raw, err := client.Function(context.Background(), targetFromServer(t, srv, true), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if requests.Load() != 1 {
			t.Fatalf("expected 1 request, got %d", requests.Load())
		}
		if gotMethod != http.MethodPost || gotPath != "/sdk" {
			t.Fatalf("unexpected request line: %s %s", gotMethod, gotPath)
		}
		if gotContentType != `text/xml; charset="utf-8"` || gotSOAPAction != SOAPAction {
			t.Fatalf("unexpected headers: ct=%q soapAction=%q", gotContentType, gotSOAPAction)
		}
		if gotAuth != "" || gotCookie != "" {
			t.Fatalf("unexpected credentials/cookie sent: auth=%q cookie=%q", gotAuth, gotCookie)
		}
		if !bytes.Equal(gotBody, CanonicalRequest()) {
			t.Fatalf("unexpected request body: %s", gotBody)
		}

		m, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("expected map result, got %T", raw)
		}
		if m["observation_complete"] != true || m["transport_encrypted"] != true ||
			m["product_line_id"] != "embeddedEsx" || m["api_type"] != "HostAgent" ||
			m["version"] != "7.0.3" || m["build"] != "24784741" ||
			m["proxy_header_present"] != false || m["session_cookie_present"] != false {
			t.Fatalf("unexpected result map: %#v", m)
		}
		if _, leaked := m["body"]; leaked {
			t.Fatal("raw body must never be exposed")
		}
		if _, leaked := m["instance_uuid"]; leaked {
			t.Fatal("raw instance_uuid must never be exposed")
		}
	})

	t.Run("does not follow redirects and reports http_redirect", func(t *testing.T) {
		var requests atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			http.Redirect(w, r, "https://127.0.0.1/sdk", http.StatusMovedPermanently)
		}))
		defer srv.Close()

		raw, err := Function(context.Background(), targetFromServer(t, srv, false), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if requests.Load() != 1 {
			t.Fatalf("expected 1 request without following redirect, got %d", requests.Load())
		}
		m := raw.(map[string]any)
		if m["observation_complete"] != false || m["failure_reason"] != "http_redirect" {
			t.Fatalf("unexpected redirect result: %#v", m)
		}
	})

	t.Run("flags proxy headers and session cookies without exposing values", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.Header().Set("Via", "1.1 corp-proxy")
			w.Header().Set("Set-Cookie", "vmware_soap_session=secret; Path=/")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(sampleESXiResponse))
		}))
		defer srv.Close()

		raw, err := Function(context.Background(), targetFromServer(t, srv, false), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		m := raw.(map[string]any)
		if m["proxy_header_present"] != true || m["session_cookie_present"] != true {
			t.Fatalf("expected proxy/cookie flags true: %#v", m)
		}
	})

	t.Run("bounds oversized response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("A"), MaxResponseBytes+1024))
		}))
		defer srv.Close()

		raw, err := Function(context.Background(), targetFromServer(t, srv, false), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		m := raw.(map[string]any)
		if m["observation_complete"] != false || m["failure_reason"] != "response_too_large" {
			t.Fatalf("unexpected oversized result: %#v", m)
		}
	})

	t.Run("rejects caller args and non-TCP endpoints", func(t *testing.T) {
		if _, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: 443, Protocol: "tcp"}, []any{"/other"}); err == nil {
			t.Fatal("expected argument rejection")
		}
		if _, err := Function(context.Background(), scribe.Target{Host: "127.0.0.1", Port: 443, Protocol: "udp"}, nil); err == nil {
			t.Fatal("expected UDP rejection")
		}
		if _, err := New(Options{Timeout: -1 * time.Second}); err == nil {
			t.Fatal("expected negative timeout rejection")
		}
	})
}
