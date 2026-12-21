# TokenConfirmation

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**Jkt** | Pointer to **string** | JKT is the base64url SHA-256 thumbprint of the bound DPoP public key. | [optional] 

## Methods

### NewTokenConfirmation

`func NewTokenConfirmation() *TokenConfirmation`

NewTokenConfirmation instantiates a new TokenConfirmation object
This constructor will assign default values to properties that have it defined,
and makes sure properties required by API are set, but the set of arguments
will change when the set of required properties is changed

### NewTokenConfirmationWithDefaults

`func NewTokenConfirmationWithDefaults() *TokenConfirmation`

NewTokenConfirmationWithDefaults instantiates a new TokenConfirmation object
This constructor will only assign default values to properties that have it defined,
but it doesn't guarantee that properties required by API are set

### GetJkt

`func (o *TokenConfirmation) GetJkt() string`

GetJkt returns the Jkt field if non-nil, zero value otherwise.

### GetJktOk

`func (o *TokenConfirmation) GetJktOk() (*string, bool)`

GetJktOk returns a tuple with the Jkt field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetJkt

`func (o *TokenConfirmation) SetJkt(v string)`

SetJkt sets Jkt field to given value.

### HasJkt

`func (o *TokenConfirmation) HasJkt() bool`

HasJkt returns a boolean if a field has been set.


[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


