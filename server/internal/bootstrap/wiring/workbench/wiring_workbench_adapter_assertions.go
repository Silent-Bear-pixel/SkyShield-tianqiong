package workbenchwiring

import (
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	infra "github.com/yyhuni/lunafox/server/internal/modules/workbench/infrastructure"
	repo "github.com/yyhuni/lunafox/server/internal/modules/workbench/repository"
)

var _ app.Store = (*repo.Store)(nil)
var _ infra.SourceStore = (*repo.Store)(nil)
