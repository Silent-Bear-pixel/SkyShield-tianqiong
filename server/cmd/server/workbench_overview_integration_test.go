package main

import (
	"context"
	"errors"
	"fmt"
	"testing"

	securityrepo "github.com/yyhuni/lunafox/server/internal/modules/security/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	"gorm.io/gorm"
)

func verifyCodeAuditInventoryIsolation(t *testing.T, db *gorm.DB, historicalID, org int, asset int64) {
	t.Helper()
	repo := securityrepo.NewVulnerabilityRepository(db)
	if _, err := repo.GetByID(historicalID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("historical source finding exposed in inventory: %v", err)
	}
	_, count, err := repo.List(1, 20, fmt.Sprintf("organizationId==\"%d\"", org), "")
	if err != nil || count != 0 {
		t.Fatalf("organization inventory includes source findings: %d %v", count, err)
	}
	_, count, err = repo.List(1, 20, `workbenchKind=="code_audit"`, "")
	if err != nil || count != 0 {
		t.Fatalf("filter can expose source findings: %d %v", count, err)
	}
	options, err := repo.ListFilterOptions("source")
	if err != nil {
		t.Fatal(err)
	}
	for _, option := range options {
		if option.Value == "code_audit" {
			t.Fatal("source finding exposed in filter options")
		}
	}
	var stored int64
	if err := db.Raw(`SELECT count(*) FROM vulnerability WHERE id=? AND asset_id=?`, historicalID, asset).Scan(&stored).Error; err != nil || stored != 1 {
		t.Fatalf("migration deleted historical evidence: %d %v", stored, err)
	}
}

func verifyCodeAuditOverview(t *testing.T, db *gorm.DB, facade *app.Facade, owner, other, org int, project, empty *app.Project) {
	t.Helper()
	ctx := context.Background()
	// A complete summary must survive project pagination and deduplicate a repeat
	// fingerprint whose latest occurrence changed from high to critical.
	all, err := facade.Overview(ctx, owner, "", 1, 1)
	if err != nil || all.ProjectCount != 2 || all.ProjectsWithFindings != 1 || all.FindingCount != 6 || all.TypeCount != 6 || all.RunCount != 4 || len(all.Projects) != 1 {
		t.Fatalf("overview page summary: %+v %v", all, err)
	}
	if all.Critical != 1 || all.High != 1 || all.Medium != 3 || all.Low != 1 || all.Info != 0 || all.Unknown != 0 || len(all.Types) != 6 {
		t.Fatalf("severity/type distribution: %+v", all)
	}
	if all.Projects[0].ID != project.ID || all.Projects[0].FindingCount != 6 || all.Projects[0].Critical != 1 || all.Projects[0].LastAuditAt == nil {
		t.Fatalf("project counts or sort: %+v", all.Projects)
	}
	second, err := facade.Overview(ctx, owner, "", 2, 1)
	if err != nil || second.FindingCount != 6 || second.ProjectCount != 2 || len(second.Projects) != 1 || second.Projects[0].ID != empty.ID || second.Projects[0].FindingCount != 0 || second.Projects[0].LastAuditAt != nil {
		t.Fatalf("pagination changed full summary or omitted empty project: %+v %v", second, err)
	}
	single, err := facade.Overview(ctx, owner, empty.ID, 1, 20)
	if err != nil || single.ProjectCount != 1 || single.FindingCount != 0 || len(single.Types) != 0 {
		t.Fatalf("empty scoped project: %+v %v", single, err)
	}
	if _, err := facade.Overview(ctx, other, project.ID, 1, 20); !errors.Is(err, app.ErrNotFound) {
		t.Fatalf("foreign project statistics exposed: %v", err)
	}
	foreign, err := facade.Overview(ctx, other, "", 1, 20)
	if err != nil || foreign.ProjectCount != 0 || foreign.FindingCount != 0 {
		t.Fatalf("foreign global statistics exposed: %+v %v", foreign, err)
	}
	if err := db.Exec(`UPDATE organization SET deleted_at=clock_timestamp() WHERE id=?`, org).Error; err != nil {
		t.Fatal(err)
	}
	hidden, readErr := facade.Overview(ctx, owner, "", 1, 20)
	restoreErr := db.Exec(`UPDATE organization SET deleted_at=NULL WHERE id=?`, org).Error
	if restoreErr != nil || readErr != nil || hidden.ProjectCount != 0 || hidden.FindingCount != 0 {
		t.Fatalf("deleted organization included: %+v %v %v", hidden, readErr, restoreErr)
	}
}

func verifyDeletedProjectOverview(t *testing.T, facade *app.Facade, owner int, id string) {
	t.Helper()
	out, err := facade.Overview(context.Background(), owner, "", 1, 20)
	if err != nil || out.ProjectCount != 1 || out.FindingCount != 0 || out.RunCount != 0 {
		t.Fatalf("deleted project counted: %+v %v", out, err)
	}
	if _, err := facade.Overview(context.Background(), owner, id, 1, 20); !errors.Is(err, app.ErrNotFound) {
		t.Fatalf("deleted project scope accessible: %v", err)
	}
}
