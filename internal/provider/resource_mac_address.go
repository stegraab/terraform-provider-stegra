package provider

import (
	"context"
	"crypto/rand"
	"errors"
	"net"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.ResourceWithImportState = &macAddressResource{}

type macAddressResource struct{}

func NewMACAddressResource() resource.Resource {
	return &macAddressResource{}
}

func (*macAddressResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_mac_address"
}

func (*macAddressResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Generates a locally administered unicast MAC address and retains it in Terraform state.",
		Attributes: map[string]schema.Attribute{
			"address": schema.StringAttribute{
				Computed:      true,
				Description:   "The MAC address in lowercase, colon-separated notation.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (*macAddressResource) Create(ctx context.Context, _ resource.CreateRequest, resp *resource.CreateResponse) {
	address, err := generateMACAddress()
	if err != nil {
		resp.Diagnostics.AddError("Could not generate a MAC address", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("address"), types.StringValue(address))...)
}

func (*macAddressResource) Read(context.Context, resource.ReadRequest, *resource.ReadResponse) {}

func (*macAddressResource) Update(_ context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.State = req.State
}

func (*macAddressResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

func (*macAddressResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	address, err := parseMACAddress(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid MAC address", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("address"), types.StringValue(address))...)
}

func generateMACAddress() (string, error) {
	var address [6]byte
	if _, err := rand.Read(address[:]); err != nil {
		return "", err
	}
	address[0] = (address[0] &^ 0x01) | 0x02 // Unicast and locally administered.
	return net.HardwareAddr(address[:]).String(), nil
}

func parseMACAddress(raw string) (string, error) {
	address, err := net.ParseMAC(raw)
	if err != nil || len(address) != 6 || address[0]&0x01 != 0 || [6]byte(address) == [6]byte{} {
		return "", errors.New("import requires a nonzero 48-bit unicast MAC address, for example 02:00:00:00:00:01")
	}
	return address.String(), nil
}
