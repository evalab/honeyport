package registry

import (
	"maps"

	"github.com/evalab/portdome/internal/core"
	"github.com/evalab/portdome/internal/module/mongo"
	"github.com/evalab/portdome/internal/module/rdp"
	"github.com/evalab/portdome/internal/module/smb"
	"github.com/evalab/portdome/internal/module/standard"
)

func All() map[string]core.Factory {
	factories := standard.Registry()
	maps.Copy(factories, mongo.Registry())
	maps.Copy(factories, smb.Registry())
	maps.Copy(factories, rdp.Registry())

	return factories
}
