package configs

import (
	"strings"
	"testing"

	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestJWTRouting_RejectedRouteRendersNoUndefinedClaims(t *testing.T) {
	t.Parallel()

	executor, err := version2.NewTemplateExecutor("version2/nginx-plus.virtualserver.tmpl", "version2/nginx-plus.transportserver.tmpl", "version2/oidc.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		subroute   bool
		policies   []v1.PolicyReference
		wantReason string
	}{
		{name: "VS without JWT policy", wantReason: "no JWT policy"},
		{name: "VSR with colliding and unowned claims", subroute: true, policies: []v1.PolicyReference{{Name: "jwt"}}, wantReason: "conflicts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vs := jwtRoutingVS(nil, []string{"jwt"}, []v1.Condition{{JWTClaimPath: "a_b", Value: "gold"}},
				jwtPolicy("jwt", authzForClaims(claimEq("a_b", "gold"))))
			rejected := v1.Route{
				Path: "/tea", Policies: tc.policies, Action: &v1.Action{Pass: "tea"},
				Matches: []v1.Match{{Action: &v1.Action{Pass: "tea"}, Conditions: []v1.Condition{
					{JWTClaimPath: "a.b", Value: "gold"}, {JWTClaimPath: "tenant", Value: "shop"},
				}}},
			}
			vs.VirtualServer.Spec.Routes[0] = rejected
			if tc.subroute {
				vs.VirtualServer.Spec.Routes[0] = v1.Route{Path: "/tea", Route: "default/tea"}
				vs.VirtualServerRoutes = []*v1.VirtualServerRoute{{
					ObjectMeta: metav1.ObjectMeta{Name: "tea", Namespace: "default"},
					Spec: v1.VirtualServerRouteSpec{
						Host:      vs.VirtualServer.Spec.Host,
						Upstreams: []v1.Upstream{{Name: "tea", Service: "tea-svc", Port: 80}}, Subroutes: []v1.Route{rejected},
					},
				}}
			}

			cfg, warnings := generateJWTTestConfig(t, vs)
			if !strings.Contains(warningsText(warnings), tc.wantReason) {
				t.Fatalf("want rejection for %q, got %v", tc.wantReason, warnings)
			}
			entry := entryLocation(t, cfg, "/tea")
			if entry.PoliciesErrorReturn == nil || entry.PoliciesErrorReturn.Code != 500 {
				t.Fatalf("rejected entry: want 500, got %v", entry.PoliciesErrorReturn)
			}
			data, err := executor.ExecuteVirtualServerTemplate(&cfg)
			if err != nil {
				t.Fatal(err)
			}
			conf := string(data)
			if strings.Contains(conf, "$jwt_default_cafe_vs_tenant") {
				t.Error("rendered configuration still refers to the rejected route's unowned tenant claim")
			}
			for _, want := range []string{
				"auth_jwt_claim_set $jwt_default_cafe_vs_a_b a_b;",
				"map $jwt_default_cafe_vs_a_b " + entryLocation(t, cfg, "/coffee").Destination + "_match_0_cond_0 {",
				"map $uri " + entry.Destination + "_match_0_cond_0 {\n    default 0;",
				"map $uri " + entry.Destination + "_match_0_cond_1 {\n    default 0;",
			} {
				if !strings.Contains(conf, want) {
					t.Errorf("missing %q in rendered configuration", want)
				}
			}
		})
	}
}
