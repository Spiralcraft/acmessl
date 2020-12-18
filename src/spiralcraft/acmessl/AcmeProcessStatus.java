package spiralcraft.acmessl;

public enum AcmeProcessStatus
  implements Comparable<AcmeProcessStatus>
{
  Initial
  ,AccountKeyValid
  ,AccountValid
  ,OrderSubmitted
  ,ChallengeTriggered
  ,AwaitingAuthorization
  ,AwaitingOrderValidation
  ,CertReceived
  ,CertOperational

}
