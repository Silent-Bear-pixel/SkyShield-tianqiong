package repository

import (
	"context"
	"strconv"

	"github.com/lib/pq"
	app "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	"gorm.io/gorm"
)

type ResourceDeletionStore struct{ db *gorm.DB }

func NewResourceDeletionStore(db *gorm.DB) *ResourceDeletionStore {
	return &ResourceDeletionStore{db: db}
}

const resourceDeletionColumns = `id::text,kind,resource_id,tenant_id::text,owner_user_id,task_id,exploration_id,COALESCE(firmware_run_id::text,'') AS firmware_run_id,ready_after,files_cleaned_at IS NULL AS cleanup_pending`

func deletionMember(tx *gorm.DB, user int) error {
	var allowed int
	if err := tx.Raw(`SELECT m.user_id FROM tenant_membership m JOIN tenant t ON t.id=m.tenant_id JOIN auth_user u ON u.id=m.user_id WHERE m.tenant_id=? AND m.user_id=? AND m.role IN ('admin','analyst') AND t.status='active' AND u.is_active FOR SHARE OF m,t,u`, assets.DefaultTenantID, user).Scan(&allowed).Error; err != nil {
		return err
	}
	if allowed == 0 {
		return app.ErrTaskNotFound
	}
	return nil
}
func (s *ResourceDeletionStore) DeleteResource(ctx context.Context, user int, kind, id string, vulnerabilities bool) (app.DeletionReceipt, error) {
	var out app.DeletionReceipt
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Same admission order as trigger dispatch and ordinary conversation deletion.
		if err := tx.Exec(`SELECT pg_advisory_xact_lock(?,?)`, 0x4147454e, 0x4a4f4253).Error; err != nil {
			return err
		}
		if err := deletionMember(tx, user); err != nil {
			return err
		}
		if err := tx.Raw(`SELECT `+resourceDeletionColumns+` FROM ai_resource_deletion WHERE tenant_id=? AND owner_user_id=? AND kind=? AND resource_id=?`, assets.DefaultTenantID, user, kind, id).Scan(&out).Error; err != nil {
			return err
		}
		if out.ID != "" {
			return nil
		}
		out.Kind, out.ResourceID, out.TenantID, out.OwnerUserID = kind, id, assets.DefaultTenantID, user
		var err error
		if kind == "conversation" {
			err = s.deleteConversation(tx, user, id, vulnerabilities, &out)
		} else {
			err = s.deleteTaskResource(tx, user, kind, id, vulnerabilities, &out)
		}
		return err
	})
	return out, err
}
func receipt(tx *gorm.DB, out *app.DeletionReceipt, vulnerabilities bool) error {
	return tx.Raw(`INSERT INTO ai_resource_deletion(tenant_id,owner_user_id,kind,resource_id,task_id,exploration_id,delete_vulnerabilities,ready_after,firmware_run_id) VALUES(?,?,?,?,?,?,?,?,NULLIF(?,'')::uuid) RETURNING `+resourceDeletionColumns, out.TenantID, out.OwnerUserID, out.Kind, out.ResourceID, out.TaskID, out.ExplorationID, vulnerabilities, out.ReadyAfter, out.FirmwareRunID).Scan(out).Error
}
func (s *ResourceDeletionStore) deleteConversation(tx *gorm.DB, user int, id string, remove bool, out *app.DeletionReceipt) error {
	var owned string
	if err := tx.Raw(`SELECT id::text FROM ai_conversation WHERE id=? AND tenant_id=? AND owner_user_id=? FOR UPDATE`, id, assets.DefaultTenantID, user).Scan(&owned).Error; err != nil {
		return err
	}
	if owned == "" {
		return app.ErrConversationNotFound
	}
	if err := tx.Raw(`SELECT GREATEST(clock_timestamp(),COALESCE((SELECT max(lease_until) FROM ai_run WHERE conversation_id=? AND status IN ('running','stopping')),clock_timestamp()),COALESCE((SELECT max(e.lease_until) FROM ai_side_session s JOIN ai_side_exchange e ON e.session_id=s.id WHERE s.conversation_id=? AND e.status='running'),clock_timestamp()))`, id, id).Row().Scan(&out.ReadyAfter); err != nil {
		return err
	}
	if err := receipt(tx, out, remove); err != nil {
		return err
	}
	if remove {
		if err := tx.Exec(`DELETE FROM vulnerability WHERE id IN (SELECT vulnerability_id FROM ai_conversation_vulnerability_report WHERE tenant_id=? AND owner_user_id=? AND conversation_id=?)`, assets.DefaultTenantID, user, id).Error; err != nil {
			return err
		}
	} else {
		if err := tx.Exec(`INSERT INTO ai_vulnerability_evidence_snapshot(source_report_id,tenant_id,owner_user_id,vulnerability_id,evidence) SELECT id,tenant_id,owner_user_id,vulnerability_id,evidence FROM ai_conversation_vulnerability_report WHERE tenant_id=? AND owner_user_id=? AND conversation_id=? ON CONFLICT DO NOTHING`, assets.DefaultTenantID, user, id).Error; err != nil {
			return err
		}
	}
	if err := tx.Exec(`UPDATE ai_task t SET status='stopped',queued=false,lease_until=NULL,updated_at=clock_timestamp() WHERE t.tenant_id=? AND t.owner_user_id=? AND t.deleted_at IS NULL AND (t.queued OR t.status IN ('created','running','paused')) AND EXISTS(SELECT 1 FROM ai_auto_task_action a JOIN ai_run r ON r.id=a.run_id WHERE a.task_id=t.id AND a.operation='spawn' AND r.conversation_id=?)`, assets.DefaultTenantID, user, id).Error; err != nil {
		return err
	}

	for _, q := range []string{
		`UPDATE ai_agent_trigger_job SET status='cancelled',error_message='会话已删除',updated_at=clock_timestamp() WHERE tenant_id=? AND owner_user_id=? AND conversation_id=? AND status IN ('queued','starting','running')`,
		`DELETE FROM ai_approval WHERE tenant_id=? AND owner_user_id=? AND conversation_id=?`,
		`DELETE FROM ai_llm_record WHERE tenant_id=? AND owner_user_id=? AND conversation_id=?`,
		`DELETE FROM ai_chat_attachment WHERE tenant_id=? AND owner_user_id=? AND scope='session' AND scope_id=?`,
		`DELETE FROM ai_conversation WHERE tenant_id=? AND owner_user_id=? AND id=?`,
	} {
		if err := tx.Exec(q, assets.DefaultTenantID, user, id).Error; err != nil {
			return err
		}
	}
	return nil
}
func (s *ResourceDeletionStore) deleteTaskResource(tx *gorm.DB, user int, kind, id string, remove bool, out *app.DeletionReceipt) error {
	task, _ := strconv.ParseInt(id, 10, 64)
	var row struct {
		ID, ExplorationID int64
		WorkbenchKind     string
	}
	if err := tx.Raw(`SELECT id,exploration_id,workbench_kind FROM ai_task WHERE id=? AND tenant_id=? AND owner_user_id=? AND deleted_at IS NULL FOR UPDATE`, task, assets.DefaultTenantID, user).Scan(&row).Error; err != nil {
		return err
	}
	if row.ID == 0 {
		return app.ErrTaskNotFound
	}
	if kind == "task_conversation" {
		var visible bool
		if err := tx.Raw(`SELECT EXISTS(SELECT 1 FROM workbench_run WHERE task_id=? AND chat_enabled) OR EXISTS(SELECT 1 FROM intranet_run WHERE task_id=? AND chat_enabled) OR EXISTS(SELECT 1 FROM firmware_run WHERE task_id=? AND chat_enabled)`, task, task, task).Scan(&visible).Error; err != nil {
			return err
		}
		if !visible {
			return app.ErrConversationNotFound
		}
	}
	out.TaskID, out.ExplorationID = task, row.ExplorationID
	if row.WorkbenchKind == "firmware_audit" {
		if err := tx.Raw(`SELECT id::text FROM firmware_run WHERE task_id=?`, task).Scan(&out.FirmwareRunID).Error; err != nil {
			return err
		}
	}
	if err := tx.Raw(`SELECT GREATEST(clock_timestamp(),COALESCE((SELECT lease_until FROM ai_task WHERE id=?),clock_timestamp()),COALESCE((SELECT lease_until FROM ai_task_main_chat_run WHERE task_id=?),clock_timestamp()),COALESCE((SELECT max(e.lease_until) FROM ai_side_session s JOIN ai_side_exchange e ON e.session_id=s.id WHERE s.task_id=? AND e.status='running'),clock_timestamp()))`, task, task, task).Row().Scan(&out.ReadyAfter); err != nil {
		return err
	}
	if err := receipt(tx, out, remove); err != nil {
		return err
	}
	if err := tx.Exec(`SELECT set_config('tianqiong.execution_mode','resource_delete',true),set_config('tianqiong.deletion_id',?,true)`, out.ID).Error; err != nil {
		return err
	}
	if remove {
		if err := tx.Exec(`DELETE FROM vulnerability WHERE id IN(SELECT vulnerability_id FROM ai_finding_risk_link WHERE task_id=? UNION SELECT o.vulnerability_id FROM workbench_finding_occurrence o JOIN workbench_run r ON r.id=o.run_id WHERE r.task_id=? UNION SELECT f.vulnerability_id FROM intranet_finding f JOIN tianqiong_ai.findings g ON g.id=f.graph_finding_id WHERE g.task_id=?)`, task, task, task).Error; err != nil {
			return err
		}
		if err := tx.Exec(`UPDATE firmware_vulnerability v SET deleted_at=clock_timestamp(),updated_at=clock_timestamp() WHERE EXISTS(SELECT 1 FROM firmware_run r JOIN firmware_finding f ON f.run_id=r.id WHERE r.task_id=? AND r.image_id=v.image_id AND f.fingerprint=v.fingerprint)`, task).Error; err != nil {
			return err
		}
	}
	if kind == "task_conversation" {
		for _, table := range []string{"workbench_run", "intranet_run", "firmware_run"} {
			if err := tx.Exec(`UPDATE `+table+` SET chat_deleted_at=COALESCE(chat_deleted_at,clock_timestamp()) WHERE task_id=?`, task).Error; err != nil {
				return err
			}
		}
		if err := tx.Exec(`UPDATE ai_task_main_chat_run SET status='stopping' WHERE task_id=?`, task).Error; err != nil {
			return err
		}
		// MainAgent and automatic workers share their workspace. Reclaim only the
		// removed chat's transcript and history while the task still owns the rest.
		if err := tx.Exec(`DELETE FROM tianqiong_ai.activity WHERE exploration_id=? AND worker='mainagent'`, row.ExplorationID).Error; err != nil {
			return err
		}
		return tx.Exec(`DELETE FROM ai_approval WHERE task_id=? AND agent_name='mainagent'`, task).Error
	}
	var children []string
	if err := tx.Raw(`SELECT DISTINCT c.id::text FROM ai_conversation c JOIN ai_agent_trigger_job j ON j.conversation_id=c.id WHERE j.source_task_id=? AND c.tenant_id=? AND c.owner_user_id=?`, task, assets.DefaultTenantID, user).Scan(&children).Error; err != nil {
		return err
	}
	for _, id := range children {
		child := app.DeletionReceipt{Kind: "conversation", ResourceID: id, TenantID: assets.DefaultTenantID, OwnerUserID: user}
		if err := s.deleteConversation(tx, user, id, remove, &child); err != nil {
			return err
		}
	}

	if err := tx.Exec(`UPDATE ai_task SET deleted_at=clock_timestamp(),status='stopped',queued=false,lease_until=NULL,updated_at=clock_timestamp() WHERE id=?`, task).Error; err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE ai_task_main_chat_run SET status='stopping' WHERE task_id=?`,
		`UPDATE ai_agent_trigger_job SET status='cancelled',error_message='任务已删除',updated_at=clock_timestamp() WHERE source_task_id=? AND status IN ('queued','starting','running')`,
		`DELETE FROM ai_approval WHERE task_id=?`,
		`DELETE FROM ai_llm_record WHERE task_id=?`,
		`DELETE FROM ai_side_session WHERE task_id=?`,
		`DELETE FROM ai_task_main_chat_wake WHERE task_id=?`,
		`DELETE FROM ai_task_intent_message WHERE task_id=?`,
	} {
		if err := tx.Exec(q, task).Error; err != nil {
			return err
		}
	}
	if err := tx.Exec(`INSERT INTO ai_llm_record_epoch(tenant_id,owner_user_id,task_id,generation) VALUES(?,?,?,1) ON CONFLICT(tenant_id,owner_user_id,task_id) DO UPDATE SET generation=ai_llm_record_epoch.generation+1`, assets.DefaultTenantID, user, task).Error; err != nil {
		return err
	}
	if err := tx.Exec(`DELETE FROM ai_chat_attachment WHERE tenant_id=? AND owner_user_id=? AND scope='task' AND scope_id=?`, assets.DefaultTenantID, user, id).Error; err != nil {
		return err
	}
	if err := tx.Exec(`DELETE FROM tianqiong_ai.activity WHERE exploration_id=?`, row.ExplorationID).Error; err != nil {
		return err
	}
	// Retain the small finding graph and immutable proof needed by saved
	// vulnerabilities; disposable runtime history and files have a separate life.
	return tx.Exec(`DELETE FROM tianqiong_ai.main_sessions WHERE exploration_id=?`, row.ExplorationID).Error
}
func (s *ResourceDeletionStore) PendingResourceDeletions(ctx context.Context) ([]app.DeletionReceipt, error) {
	items := []app.DeletionReceipt{}
	err := s.db.WithContext(ctx).Raw(`SELECT ` + resourceDeletionColumns + ` FROM ai_resource_deletion WHERE files_cleaned_at IS NULL AND ready_after<=clock_timestamp() ORDER BY ready_after LIMIT 100`).Scan(&items).Error
	return items, err
}
func (s *ResourceDeletionStore) CompleteResourceDeletion(ctx context.Context, id string) error {
	return s.db.WithContext(ctx).Exec(`UPDATE ai_resource_deletion SET files_cleaned_at=clock_timestamp() WHERE id=?`, id).Error
}

func (s *ResourceDeletionStore) DeleteRecord(ctx context.Context, user int, kind string, id int64) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := deletionMember(tx, user); err != nil {
			return err
		}
		if kind == "approval" {
			var row struct {
				ID   int64
				Live bool
			}
			if err := tx.Raw(`SELECT a.id,(EXISTS(SELECT 1 FROM ai_run r WHERE r.id=a.run_id AND r.status='running' AND r.lease_until>clock_timestamp()) OR COALESCE(tianqiong_ai.task_run_live(a.task_id,a.owner_user_id,a.run_id),false)) AS live FROM ai_approval a WHERE a.id=? AND a.tenant_id=? AND a.owner_user_id=? FOR UPDATE`, id, assets.DefaultTenantID, user).Scan(&row).Error; err != nil {
				return err
			}
			if row.ID == 0 {
				return app.ErrTaskNotFound
			}
			if row.Live {
				return app.ErrDeletionBusy
			}
			return tx.Exec(`DELETE FROM ai_approval WHERE id=? AND tenant_id=? AND owner_user_id=?`, id, assets.DefaultTenantID, user).Error
		}
		if kind == "tool" {
			var row struct {
				ID                               int64
				RunID, ConversationID, ToolUseID string
				Live                             bool
			}
			if err := tx.Raw(`SELECT a.id,a.run_id::text,a.conversation_id::text,a.tool_use_id,r.status='running' AND r.lease_until>clock_timestamp() AS live FROM ai_conversation_activity a JOIN ai_run r ON r.id=a.run_id WHERE a.id=? AND a.tenant_id=? AND a.owner_user_id=? AND a.kind='tool_use' FOR UPDATE OF r,a`, id, assets.DefaultTenantID, user).Scan(&row).Error; err != nil {
				return err
			}
			if row.ID == 0 {
				return app.ErrConversationNotFound
			}
			if row.Live {
				return app.ErrDeletionBusy
			}
			return tx.Exec(`DELETE FROM ai_conversation_activity a WHERE a.tenant_id=? AND a.owner_user_id=? AND a.conversation_id=? AND a.run_id=? AND (a.id=? OR a.kind='tool_result' AND a.tool_use_id=? AND a.id>? AND NOT EXISTS(SELECT 1 FROM ai_conversation_activity n WHERE n.run_id=a.run_id AND n.conversation_id=a.conversation_id AND n.kind='tool_use' AND n.tool_use_id=a.tool_use_id AND n.id>? AND n.id<a.id))`, assets.DefaultTenantID, user, row.ConversationID, row.RunID, id, row.ToolUseID, id, id).Error
		}
		if kind != "task_tool" {
			return app.ErrInvalidInput
		}
		var row struct {
			ID, TaskID, ExplorationID int64
			Live                      bool
		}
		if err := tx.Raw(`SELECT a.id,t.id AS task_id,t.exploration_id,COALESCE(tianqiong_ai.task_run_live(t.id,t.owner_user_id,a.execution_id),false) AS live FROM tianqiong_ai.activity a JOIN ai_task t ON t.exploration_id=a.exploration_id WHERE a.id=? AND t.tenant_id=? AND t.owner_user_id=? AND a.kind='tool_use' FOR UPDATE OF t,a`, id, assets.DefaultTenantID, user).Scan(&row).Error; err != nil {
			return err
		}
		if row.ID == 0 {
			return app.ErrTaskNotFound
		}
		if row.Live {
			return app.ErrDeletionBusy
		}
		ids := []int64{id}
		var results []int64
		if err := tx.Raw(`SELECT x.id FROM tianqiong_ai.activity u JOIN tianqiong_ai.activity x ON x.exploration_id=u.exploration_id AND x.execution_id=u.execution_id AND x.worker IS NOT DISTINCT FROM u.worker AND x.node_id IS NOT DISTINCT FROM u.node_id AND x.tool_use_id=u.tool_use_id AND x.kind='tool_result' AND x.id>u.id WHERE u.id=? AND NOT EXISTS(SELECT 1 FROM tianqiong_ai.activity n WHERE n.exploration_id=u.exploration_id AND n.execution_id=u.execution_id AND n.worker IS NOT DISTINCT FROM u.worker AND n.node_id IS NOT DISTINCT FROM u.node_id AND n.tool_use_id=u.tool_use_id AND n.kind='tool_use' AND n.id>u.id AND n.id<x.id)`, id).Scan(&results).Error; err != nil {
			return err
		}
		ids = append(ids, results...)
		encoded, _ := pq.Int64Array(ids).Value()
		if err := tx.Exec(`SELECT set_config('tianqiong.execution_mode','record_delete',true),set_config('tianqiong.owner_user_id',?,true),set_config('tianqiong.deletion_activity_ids',?,true)`, strconv.Itoa(user), encoded).Error; err != nil {
			return err
		}
		return tx.Exec(`DELETE FROM tianqiong_ai.activity WHERE exploration_id=? AND id=ANY(?::bigint[])`, row.ExplorationID, pq.Int64Array(ids)).Error
	})
}
