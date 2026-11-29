-- Source: LobbyDB_RE.dbo.usp_SearchCharacterInWorld (OBJECT_DEFINITION, read-only export)
-- ===========================================================
-- Title		:	usp_SearchCharacterInWorld
-- Author		:	??? / Chang-yong Lee (sibukano@ncsoft.com)
-- Create date	:	2013-06-28
-- Description	:	
-- ===========================================================
CREATE PROCEDURE dbo.usp_SearchCharacterInWorld
(
	@SearchCount	INT,
	@SearchType		TINYINT,
	@SearchString	NVARCHAR(32),
	@PagingKey		NVARCHAR(32),
	@WorldID		SMALLINT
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
		IF	(	ISNULL(@SearchCount, -1) <= 0
				OR	ISNULL(@SearchType, 0) = 0
				OR	ISNULL(@SearchString, N'') = N''
				OR	(@SearchType IN (2, 3) AND ISNULL(@PagingKey, N'') = N'')
				OR	ISNULL(@WorldID, -1) <= 0	)
			RAISERROR(N'invalid parameter, searchCount:%d, searchType:%d, searchString:%s, pagingKey:%s, worldId:%d', 16, @ERR_FAILURE,
											@SearchCount, @SearchType, @SearchString, @PagingKey, @WorldID);
		
		BEGIN
			IF	(@SearchType = 1)	BEGIN	-- First
				SELECT	[Character].PCID,
						[Character].WorldID,
						GameWorld.WorldName,
						[Character].Job,
						[Character].[Level],
						[Character].CharacterName
				FROM	(
							SELECT	PCID,
									WorldID,
									Job,
									[Level],
									CharacterName
							FROM	(
										SELECT	TOP(@SearchCount)
												PCID,
												WorldID,
												Job,
												[Level],
												CharacterName
										FROM	dbo.[Character]
										WITH	(READUNCOMMITTED, INDEX(IX_Character_SearchCharacterInWorld))
										WHERE	WorldID			= @WorldID
										AND		CharacterName	>= @SearchString
										AND		CharacterState	IN (2, 3, 4, 5)		-- Creation Completion, Deletion Try, Deletion Waiting, Restoration Try
										ORDER BY WorldID ASC, CharacterName ASC
									)	[Character]
						)	[Character]
						INNER LOOP JOIN
						(
							SELECT	WorldID,
									WorldName
							FROM	dbo.GameWorld
							WITH	(READUNCOMMITTED, FORCESEEK)
						)	GameWorld
						ON	GameWorld.WorldID	= [Character].WorldID
				WHERE	CharacterName	LIKE @SearchString + N'%'
				ORDER BY CharacterName ASC;
			END
			ELSE IF (@SearchType = 2)	BEGIN	-- Next
				SELECT	[Character].PCID,
						[Character].WorldID,
						GameWorld.WorldName,
						[Character].Job,
						[Character].[Level],
						[Character].CharacterName
				FROM	(
							SELECT	PCID,
									WorldID,
									Job,
									[Level],
									CharacterName
							FROM	(
										SELECT	TOP(@SearchCount)
												PCID,
												WorldID,
												Job,
												[Level],
												CharacterName
										FROM	dbo.[Character]
										WITH	(READUNCOMMITTED, INDEX(IX_Character_SearchCharacterInWorld))
										WHERE	WorldID			= @WorldID
										AND		CharacterName	> @PagingKey
										AND		CharacterState	IN (2, 3, 4, 5)		-- Creation Completion, Deletion Try, Deletion Waiting, Restoration Try
										ORDER BY WorldID ASC, CharacterName ASC
									)	[Character]
						)	[Character]
						INNER LOOP JOIN
						(
							SELECT	WorldID,
									WorldName
							FROM	dbo.GameWorld
							WITH	(READUNCOMMITTED, FORCESEEK)
						)	GameWorld
						ON	GameWorld.WorldID	= [Character].WorldID
				WHERE	CharacterName	LIKE @SearchString + N'%'
				ORDER BY CharacterName ASC;
			END
			ELSE IF (@SearchType = 3)	BEGIN	-- Prev
				SELECT	[Character].PCID,
						[Character].WorldID,
						GameWorld.WorldName,
						[Character].Job,
						[Character].[Level],
						[Character].CharacterName
				FROM	(
							SELECT	PCID,
									WorldID,
									Job,
									[Level],
									CharacterName
							FROM	(
										SELECT	TOP(@SearchCount)
												PCID,
												WorldID,
												Job,
												[Level],
												CharacterName
										FROM	dbo.[Character]
										WITH	(READUNCOMMITTED, INDEX(IX_Character_SearchCharacterInWorld))
										WHERE	WorldID			= @WorldID
										AND		CharacterName	< @PagingKey
										AND		CharacterState	IN (2, 3, 4, 5)		-- Creation Completion, Deletion Try, Deletion Waiting, Restoration Try
										ORDER BY WorldID DESC, CharacterName DESC
									)	[Character]
						)	[Character]
						INNER LOOP JOIN
						(
							SELECT	WorldID,
									WorldName
							FROM	dbo.GameWorld
							WITH	(READUNCOMMITTED, FORCESEEK)
						)	GameWorld
						ON	GameWorld.WorldID	= [Character].WorldID
				WHERE	CharacterName	LIKE @SearchString + N'%'
				ORDER BY CharacterName DESC;
			END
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


