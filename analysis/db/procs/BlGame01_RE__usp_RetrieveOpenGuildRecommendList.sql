-- Source: BlGame01_RE.dbo.usp_RetrieveOpenGuildRecommendList (OBJECT_DEFINITION, read-only export)
-- =============================================================
-- Title		:	usp_RetrieveOpenGuildRecommendList
-- Author		:	AßA±½Ä / YoonShik Choo (soulmate@ncsoft.com)
-- Create date	:	2016-11-11
-- Description	:	Cluster 3» AüA¼ 1rÆÄ Aß °¡AOµE 1rÆÄ¿oAÇ ¼ö°¡ MaxMeberCount AIÇIAI°í 
--					AÖ±U MAI 3» Logout ±â·IAI AÖ'A 1rÆÄ¿oAÇ ¼ö * AüA¼ 1rÆÄ¿oAÇ ¼ö°¡ 
--					,1Aº ¼o¼-·I ListCount ,,Å- AE,ÇÑ'U.
-- =============================================================
CREATE PROCEDURE dbo.usp_RetrieveOpenGuildRecommendList
(
	@Faction			TINYINT,
	@ListCount			SMALLINT,
	@SearchDay			SMALLINT,
	@MaxMemberCount		SMALLINT
)
AS
BEGIN
	SET NOCOUNT, XACT_ABORT ON;
	
	DECLARE	@INIT_TRANCOUNT		INT	= @@TRANCOUNT, 
			-- Error Code
			@ERR_SUCCESS		INT = 0,
			@ERR_FAILURE		INT = 1;
	
	BEGIN TRY
		-- Transaction validity check
		IF	(@@NESTLEVEL = 1 AND @INIT_TRANCOUNT > 0)
			RAISERROR(N'invalid initial transaction, init trancount:%d', 16, @ERR_FAILURE, @INIT_TRANCOUNT);
		
		-- Parameter validity check
		IF	(	ISNULL(@ListCount, -1) <= 0
				OR	ISNULL(@SearchDay, -1) <= 0
				OR	ISNULL(@MaxMemberCount, -1) <= 0	
				OR	ISNULL(@Faction, -1) <= 0	)
			RAISERROR(N'invalid parameter, faction:%d, listCount:%d, searchDay:%d, maxMemberCount:%d', 16, @ERR_FAILURE, @Faction, @ListCount, @SearchDay, @MaxMemberCount);
		
		BEGIN
			
			DECLARE @LogoutTimeLimit BIGINT = CONVERT(BIGINT, DATEDIFF(s, '19700108', DATEADD(DAY,@SearchDay * -1,GETDATE())))			
			
			SELECT TOP(@ListCount) 
				GD.GuildID,
				MAX(GD.GuildName) AS GuildName,
				COUNT(*) AS GuildMemberCount
				--,SUM(CASE WHEN CP.logout_time >= @LogoutTimeLimit THEN 1 ELSE 0 END) AS GuildMemberLoginRecently
			FROM 
				dbo.Guild AS GD WITH(NOLOCK)
					INNER JOIN 
				dbo.GuildMember AS GM WITH(NOLOCK)
						ON GD.GuildID = GM.GuildID
					INNER JOIN
				dbo.CreatureProperty AS CP WITH(NOLOCK)
					ON GM.PCID = CP.pcid
			WHERE 
				GD.GuildType = 2
				AND	GD.Faction = @Faction
			GROUP BY GD.GuildID
			HAVING COUNT(*) < @MaxMemberCount
			ORDER BY 
				(COUNT(*) * SUM(CASE WHEN CP.logout_time >= @LogoutTimeLimit THEN 1 ELSE 0 END)) DESC, 
				GuildName ASC
		END
		
		RETURN	@ERR_SUCCESS;
	END TRY
	BEGIN CATCH
		IF	(XACT_STATE() != 0 AND @INIT_TRANCOUNT = 0)	BEGIN
			ROLLBACK;
			EXEC dbo.usp_LogError;
		END
		
		DECLARE	@ERR_NUMBER		INT				= ERROR_NUMBER(),
				@ERR_SEVERITY	INT				= ERROR_SEVERITY(),
				@ERR_STATE		INT				= ERROR_STATE(),
				@ERR_PROCEDURE	NVARCHAR(126)	= ERROR_PROCEDURE(),
				@ERR_MESSAGE	NVARCHAR(2048)	= ERROR_MESSAGE(),
				@ERR_CODE		INT				= @ERR_FAILURE;
		
		IF	(@ERR_NUMBER >= 50000)	BEGIN
			IF	(@ERR_PROCEDURE = OBJECT_NAME(@@PROCID))
				SET	@ERR_CODE = @ERR_STATE;
		END
		
		IF	(@@NESTLEVEL = 1)
			RAISERROR(N'[%s], %s', @ERR_SEVERITY, @ERR_CODE, @ERR_PROCEDURE, @ERR_MESSAGE);
		ELSE
			RAISERROR(@ERR_MESSAGE, @ERR_SEVERITY, @ERR_CODE);
		
		RETURN	@ERR_CODE;
	END CATCH
END



