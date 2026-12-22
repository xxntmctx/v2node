package core

import (
	"encoding/json" // Added
	"fmt"  // Added
	"sort" // Added
	"sync"

	log "github.com/sirupsen/logrus"
	panel "github.com/xxntmctx/v2node/api/v2board"
	"github.com/xxntmctx/v2node/conf"
	"github.com/xxntmctx/v2node/core/app/dispatcher"
	"github.com/xxntmctx/v2node/limiter"
	_ "github.com/xxntmctx/v2node/core/distro/all"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	coreConf "github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

type AddUsersParams struct {
	Tag   string
	Users []panel.UserInfo
	*panel.NodeInfo
}

type V2Core struct {
	Config     *conf.Conf
	ReloadCh   chan struct{}
	access     sync.Mutex
	Server     *core.Instance
	users      *UserMap
	ihm        inbound.Manager
	ohm        outbound.Manager
	dispatcher *dispatcher.DefaultDispatcher
}

type UserMap struct {
	uidMap sync.Map // map[string]int
}

func New(config *conf.Conf) *V2Core {
	core := &V2Core{
		Config: config,
		users:  &UserMap{},
	}
	return core
}

func (v *V2Core) Start(infos []*panel.NodeInfo) error {
	v.access.Lock()
	defer v.access.Unlock()
	v.Server = getCore(v.Config, infos)
	if err := v.Server.Start(); err != nil {
		return err
	}
	v.ihm = v.Server.GetFeature(inbound.ManagerType()).(inbound.Manager)
	v.ohm = v.Server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	v.dispatcher = v.Server.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	v.dispatcher.MaxUserConn = v.Config.Monitor.MaxUserConn // Added: 注入单用户最大并发连接硬上限

	// Added: 预编译并注入域名限制规则
	if len(v.Config.DomainLimits) > 0 {
		var ruleList []json.RawMessage
		for _, limit := range v.Config.DomainLimits {
			ruleMap := map[string]interface{}{
				"type":        "field",
				"domain":      limit.Domains,
				"outboundTag": "domain_limit_placeholder",
			}
			raw, err := json.Marshal(ruleMap)
			if err != nil {
				return fmt.Errorf("failed to marshal domain limit rule: %w", err)
			}
			ruleList = append(ruleList, raw)
		}
		routerConfig := &coreConf.RouterConfig{
			RuleList: ruleList,
		}
		builtConfig, err := routerConfig.Build()
		if err != nil {
			return fmt.Errorf("failed to build router config for domain limits: %w", err)
		}

		var compiledLimits []dispatcher.CompiledDomainLimit
		for i, limit := range v.Config.DomainLimits {
			routingRule := builtConfig.Rule[i]
			condition, err := routingRule.BuildCondition()
			if err != nil {
				return fmt.Errorf("failed to build routing condition for domain limit: %w", err)
			}
			compiledLimits = append(compiledLimits, dispatcher.CompiledDomainLimit{
				Condition: condition,
				MaxConn:   limit.MaxConn,
				RawList:   limit.Domains,
			})
		}
		v.dispatcher.CompiledDomainLimits = compiledLimits
	}
	return nil
}

func (v *V2Core) Close() error {
	v.access.Lock()
	defer v.access.Unlock()
	v.Config = nil
	v.ihm = nil
	v.ohm = nil
	v.dispatcher = nil
	err := v.Server.Close()
	if err != nil {
		return err
	}
	return nil
}

func getCore(c *conf.Conf, infos []*panel.NodeInfo) *core.Instance {
	// Log Config
	coreLogConfig := &coreConf.LogConfig{
		LogLevel:  c.LogConfig.Level,
		AccessLog: c.LogConfig.Access,
		ErrorLog:  c.LogConfig.Output,
	}
	// Custom config
	var localPath string
	for _, nc := range c.NodeConfigs {
		if nc.CustomConfigPath != "" {
			localPath = nc.CustomConfigPath
			break
		}
	}
	dnsConfig, outBoundConfig, routeConfig, err := GetCustomConfig(infos, localPath)
	if err != nil {
		log.WithField("err", err).Panic("failed to build custom config")
	}
	// Inbound config
	var inBoundConfig []*core.InboundHandlerConfig

	// Policy config
	// Modified
	levelPolicyConfig := &coreConf.Policy{
		StatsUserUplink:   true,
		StatsUserDownlink: true,
		Handshake:         proto.Uint32(c.PolicyConfig.Handshake),
		ConnectionIdle:    proto.Uint32(c.PolicyConfig.ConnectionIdle),
		UplinkOnly:        proto.Uint32(c.PolicyConfig.UplinkOnly),
		DownlinkOnly:      proto.Uint32(c.PolicyConfig.DownlinkOnly),
		BufferSize:        proto.Int32(c.PolicyConfig.BufferSize),
	}
	corePolicyConfig := &coreConf.PolicyConfig{}
	corePolicyConfig.Levels = map[uint32]*coreConf.Policy{0: levelPolicyConfig}
	policyConfig, _ := corePolicyConfig.Build()
	// Build Xray conf
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(coreLogConfig.Build()),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(policyConfig),
			serial.ToTypedMessage(dnsConfig),
			serial.ToTypedMessage(routeConfig),
		},
		Inbound:  inBoundConfig,
		Outbound: outBoundConfig,
	}
	server, err := core.New(config)
	if err != nil {
		log.WithField("err", err).Error("failed to create Xray instance with local/custom outbounds, attempting automated recovery")
		// Always preserve core built-in outbounds: direct, block, dns_out
		validOutbounds := make([]*core.OutboundHandlerConfig, 0, len(outBoundConfig))
		for _, ob := range outBoundConfig {
			if ob.Tag == "direct" || ob.Tag == "block" || ob.Tag == "dns_out" {
				validOutbounds = append(validOutbounds, ob)
			}
		}
		// Test each optional custom outbound individually
		for _, ob := range outBoundConfig {
			if ob.Tag == "direct" || ob.Tag == "block" || ob.Tag == "dns_out" {
				continue
			}
			testConfig := &core.Config{
				App:      config.App,
				Inbound:  inBoundConfig,
				Outbound: append(validOutbounds, ob),
			}
			if testServer, testErr := core.New(testConfig); testErr == nil {
				_ = testServer.Close()
				validOutbounds = append(validOutbounds, ob)
			} else {
				log.WithFields(log.Fields{
					"tag": ob.Tag,
					"err": testErr,
				}).Warn("pruned faulty custom outbound to prevent service crash")
			}
		}
		config.Outbound = validOutbounds
		server, err = core.New(config)
		if err != nil {
			log.WithField("err", err).Panic("failed to create instance after outbound recovery")
		}
		log.Info("Xray instance recovered successfully after pruning faulty outbounds")
	}
	log.Info("Xray Core Version: ", core.Version())
	return server
}

// GetTopActiveUsers returns active users sorted by connection count descending.
// Added
func (v *V2Core) GetTopActiveUsers(n int) []string {
	v.access.Lock()
	disp := v.dispatcher
	v.access.Unlock()
	if disp == nil {
		return nil
	}

	type userConn struct {
		Email string
		Conns int
	}
	var users []userConn

	disp.LinkManagers.Range(func(key, value interface{}) bool {
		email, ok := key.(string)
		if !ok {
			return true
		}
		lm, ok := value.(*dispatcher.LinkManager)
		if !ok || lm == nil {
			return true
		}
		conns := lm.GetActiveCount()
		if conns > 0 {
			users = append(users, userConn{
				Email: email,
				Conns: conns,
			})
		}
		return true
	})

	sort.Slice(users, func(i, j int) bool {
		return users[i].Conns > users[j].Conns
	})

	var result []string
	for i := 0; i < len(users) && i < n; i++ {
		result = append(result, fmt.Sprintf("%s(conns:%d)", users[i].Email, users[i].Conns))
	}
	return result
}

// GetTopDomainsForUser returns the top N active destinations for a user.
// Added
func (v *V2Core) GetTopDomainsForUser(email string, n int) []string {
	v.access.Lock()
	disp := v.dispatcher
	v.access.Unlock()
	if disp == nil {
		return nil
	}

	val, ok := disp.LinkManagers.Load(email)
	if !ok {
		return nil
	}
	lm, ok := val.(*dispatcher.LinkManager)
	if !ok || lm == nil {
		return nil
	}
	return lm.GetTopDomains(n)
}

// GetActiveIPsForUser returns the top N active IPs for a user.
// Added
func (v *V2Core) GetActiveIPsForUser(email string, n int) []string {
	return limiter.GetActiveIPsForAllLimiters(email, n)
}
