package spiralcraft.acmessl;

public enum AcmeProcessStatus
  implements Comparable<AcmeProcessStatus>
{
  Initial
  ,AccountKeyValid
  ,AccountValid
  ,OrderOpened
  ,ChallengeTriggered
  ,OrderValidated
  ,OrderExecuted
  ,CertOperational
  ,CertRenewalRequired

}
